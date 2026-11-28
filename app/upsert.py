"""Insert-or-update that survives a concurrent insert of the same key.

PostgreSQL uses INSERT ... ON CONFLICT. Other dialects use a savepoint so a
unique-constraint race updates the existing row instead of aborting the job.
Rows already pending in this session are updated in place so a batch cannot
insert the same key twice.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session


def _pending(db: Session, model, keys: dict):
    for obj in list(db.new):
        if isinstance(obj, model) and all(getattr(obj, key, None) == value for key, value in keys.items()):
            return obj
    return None


def _assign(row, values: dict) -> None:
    for key, value in values.items():
        if value is None:
            continue
        setattr(row, key, value)


def upsert(db: Session, model, *, keys: dict, values: dict, preserve: tuple[str, ...] = ()):
    """Return the persisted row for `keys`, inserting or updating it."""
    pending = _pending(db, model, keys)
    if pending is not None:
        _assign(pending, {key: value for key, value in values.items() if key not in preserve or not getattr(pending, key, None)})
        return pending
    bind = db.get_bind()
    table = model.__table__
    payload = {**keys, **{key: value for key, value in values.items() if value is not None}}
    if bind is not None and bind.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as pg_insert

        stmt = pg_insert(table).values(**payload)
        assignments = {key: stmt.excluded[key] for key in values if key in table.c and key not in preserve}
        if assignments:
            stmt = stmt.on_conflict_do_update(index_elements=list(keys), set_=assignments)
        else:
            stmt = stmt.on_conflict_do_nothing(index_elements=list(keys))
        db.execute(stmt)
        db.flush()
        return db.scalar(select(model).filter_by(**keys))
    existing = db.scalar(select(model).filter_by(**keys))
    if existing is not None:
        _assign(existing, {key: value for key, value in values.items() if key not in preserve})
        return existing
    row = model(**payload)
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
        return row
    except IntegrityError:
        winner = db.scalar(select(model).filter_by(**keys))
        if winner is None:
            raise
        _assign(winner, {key: value for key, value in values.items() if key not in preserve})
        return winner
