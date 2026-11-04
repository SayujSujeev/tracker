-- Generated from app/models.py. Do not edit by hand.


CREATE TABLE api_keys (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	prefix VARCHAR(16) NOT NULL, 
	key_hash VARCHAR(64) NOT NULL, 
	role VARCHAR(32) NOT NULL, 
	is_active BOOLEAN DEFAULT '1' NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	last_used_at TIMESTAMP WITHOUT TIME ZONE, 
	PRIMARY KEY (id), 
	UNIQUE (key_hash)
);


CREATE TABLE articles (
	id SERIAL NOT NULL, 
	source VARCHAR(200) NOT NULL, 
	feed_name VARCHAR(200) NOT NULL, 
	author VARCHAR(200) NOT NULL, 
	title TEXT NOT NULL, 
	url VARCHAR(1000) NOT NULL, 
	published_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	collected_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	content TEXT NOT NULL, 
	summary TEXT NOT NULL, 
	content_hash VARCHAR(64) NOT NULL, 
	countries_text VARCHAR(500) NOT NULL, 
	industries_text VARCHAR(300) NOT NULL, 
	is_mena BOOLEAN DEFAULT '0' NOT NULL, 
	priority_sector BOOLEAN DEFAULT '0' NOT NULL, 
	risk_score INTEGER NOT NULL, 
	risk_level VARCHAR(20) NOT NULL, 
	explanation JSON NOT NULL, 
	demo BOOLEAN DEFAULT '0' NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (url)
);


CREATE TABLE audit_logs (
	id SERIAL NOT NULL, 
	actor VARCHAR(320) NOT NULL, 
	action VARCHAR(80) NOT NULL, 
	resource VARCHAR(200) NOT NULL, 
	detail TEXT NOT NULL, 
	ip VARCHAR(64) NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);


CREATE TABLE brands (
	id SERIAL NOT NULL, 
	name VARCHAR(160) NOT NULL, 
	slug VARCHAR(160) NOT NULL, 
	sector VARCHAR(40) NOT NULL, 
	official_domains JSON NOT NULL, 
	keywords JSON NOT NULL, 
	email_domains JSON NOT NULL, 
	case_sensitive BOOLEAN DEFAULT '0' NOT NULL, 
	active BOOLEAN DEFAULT '1' NOT NULL, 
	discovered BOOLEAN DEFAULT '0' NOT NULL, 
	notes TEXT NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);


CREATE TABLE cves (
	id SERIAL NOT NULL, 
	cve_id VARCHAR(24) NOT NULL, 
	title TEXT NOT NULL, 
	description TEXT NOT NULL, 
	cvss FLOAT NOT NULL, 
	severity VARCHAR(20) NOT NULL, 
	vendors JSON NOT NULL, 
	products JSON NOT NULL, 
	industries JSON NOT NULL, 
	kev BOOLEAN DEFAULT '0' NOT NULL, 
	ransomware_use BOOLEAN DEFAULT '0' NOT NULL, 
	exploited BOOLEAN DEFAULT '0' NOT NULL, 
	watched BOOLEAN DEFAULT '0' NOT NULL, 
	published TIMESTAMP WITHOUT TIME ZONE, 
	"references" JSON NOT NULL, 
	mitigation TEXT NOT NULL, 
	source VARCHAR(80) NOT NULL, 
	risk_score INTEGER NOT NULL, 
	risk_level VARCHAR(20) NOT NULL, 
	explanation JSON NOT NULL, 
	PRIMARY KEY (id)
);


CREATE TABLE feeds (
	id SERIAL NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	url TEXT NOT NULL, 
	category VARCHAR(40) NOT NULL, 
	enabled BOOLEAN DEFAULT '1' NOT NULL, 
	notes TEXT NOT NULL, 
	last_polled_at TIMESTAMP WITHOUT TIME ZONE, 
	last_status VARCHAR(32) NOT NULL, 
	last_error TEXT NOT NULL, 
	items_ingested INTEGER NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);


CREATE TABLE iocs (
	id SERIAL NOT NULL, 
	ioc_type VARCHAR(32) NOT NULL, 
	value VARCHAR(1000) NOT NULL, 
	normalized VARCHAR(1000) NOT NULL, 
	first_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	last_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	severity INTEGER NOT NULL, 
	risk_level VARCHAR(20) NOT NULL, 
	malware_family VARCHAR(120) NOT NULL, 
	actor_name VARCHAR(160) NOT NULL, 
	countries_text VARCHAR(500) NOT NULL, 
	exportable BOOLEAN DEFAULT '0' NOT NULL, 
	demo BOOLEAN DEFAULT '0' NOT NULL, 
	tags JSON NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_ioc_type_value UNIQUE (ioc_type, normalized)
);


CREATE TABLE job_runs (
	id SERIAL NOT NULL, 
	name VARCHAR(80) NOT NULL, 
	started_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	finished_at TIMESTAMP WITHOUT TIME ZONE, 
	status VARCHAR(20) NOT NULL, 
	detail TEXT NOT NULL, 
	PRIMARY KEY (id)
);


CREATE TABLE risk_assessments (
	id SERIAL NOT NULL, 
	subject_type VARCHAR(32) NOT NULL, 
	subject_key VARCHAR(200) NOT NULL, 
	score INTEGER NOT NULL, 
	level VARCHAR(20) NOT NULL, 
	explanation JSON NOT NULL, 
	calculated_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_risk_subject UNIQUE (subject_type, subject_key)
);


CREATE TABLE threat_actors (
	id SERIAL NOT NULL, 
	name VARCHAR(160) NOT NULL, 
	aliases JSON NOT NULL, 
	sophistication INTEGER NOT NULL, 
	description TEXT NOT NULL, 
	motivations VARCHAR(200) NOT NULL, 
	countries JSON NOT NULL, 
	industries JSON NOT NULL, 
	malware JSON NOT NULL, 
	last_seen TIMESTAMP WITHOUT TIME ZONE, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);


CREATE TABLE users (
	id SERIAL NOT NULL, 
	email VARCHAR(320) NOT NULL, 
	full_name VARCHAR(200) NOT NULL, 
	password_hash VARCHAR(500) NOT NULL, 
	role VARCHAR(32) NOT NULL, 
	is_active BOOLEAN DEFAULT '1' NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);


CREATE TABLE actor_techniques (
	id SERIAL NOT NULL, 
	actor_id INTEGER NOT NULL, 
	technique_id VARCHAR(16) NOT NULL, 
	tactic VARCHAR(80) NOT NULL, 
	name VARCHAR(160) NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_actor_technique UNIQUE (actor_id, technique_id), 
	FOREIGN KEY(actor_id) REFERENCES threat_actors (id) ON DELETE CASCADE
);


CREATE TABLE article_actors (
	id SERIAL NOT NULL, 
	article_id INTEGER NOT NULL, 
	actor_id INTEGER NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_article_actor UNIQUE (article_id, actor_id), 
	FOREIGN KEY(article_id) REFERENCES articles (id) ON DELETE CASCADE, 
	FOREIGN KEY(actor_id) REFERENCES threat_actors (id) ON DELETE CASCADE
);


CREATE TABLE brand_mentions (
	id SERIAL NOT NULL, 
	article_id INTEGER NOT NULL, 
	brand_id INTEGER NOT NULL, 
	confidence FLOAT NOT NULL, 
	snippet TEXT NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_article_brand UNIQUE (article_id, brand_id), 
	FOREIGN KEY(article_id) REFERENCES articles (id) ON DELETE CASCADE, 
	FOREIGN KEY(brand_id) REFERENCES brands (id) ON DELETE CASCADE
);


CREATE TABLE cve_mentions (
	id SERIAL NOT NULL, 
	article_id INTEGER NOT NULL, 
	cve_id VARCHAR(24) NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_article_cve UNIQUE (article_id, cve_id), 
	FOREIGN KEY(article_id) REFERENCES articles (id) ON DELETE CASCADE
);


CREATE TABLE darkweb_mentions (
	id SERIAL NOT NULL, 
	external_id VARCHAR(64) NOT NULL, 
	source_type VARCHAR(40) NOT NULL, 
	source_name VARCHAR(200) NOT NULL, 
	title TEXT NOT NULL, 
	url VARCHAR(1000) NOT NULL, 
	excerpt TEXT NOT NULL, 
	victim VARCHAR(300) NOT NULL, 
	country VARCHAR(80) NOT NULL, 
	industry VARCHAR(80) NOT NULL, 
	actor_name VARCHAR(160) NOT NULL, 
	mention_type VARCHAR(40) NOT NULL, 
	exposure_count INTEGER, 
	email_domain VARCHAR(200) NOT NULL, 
	brand_id INTEGER, 
	brand_names JSON NOT NULL, 
	discovered_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	verified BOOLEAN DEFAULT '0' NOT NULL, 
	demo BOOLEAN DEFAULT '0' NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(brand_id) REFERENCES brands (id) ON DELETE SET NULL
);


CREATE TABLE enrichments (
	id SERIAL NOT NULL, 
	ioc_id INTEGER NOT NULL, 
	provider VARCHAR(40) NOT NULL, 
	payload JSON NOT NULL, 
	fetched_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	expires_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_enrichment_provider UNIQUE (ioc_id, provider), 
	FOREIGN KEY(ioc_id) REFERENCES iocs (id) ON DELETE CASCADE
);


CREATE TABLE impersonations (
	id SERIAL NOT NULL, 
	kind VARCHAR(32) NOT NULL, 
	value VARCHAR(300) NOT NULL, 
	brand_id INTEGER, 
	classification VARCHAR(20) NOT NULL, 
	confidence FLOAT NOT NULL, 
	reason TEXT NOT NULL, 
	resolves BOOLEAN, 
	first_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	last_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	source VARCHAR(80) NOT NULL, 
	demo BOOLEAN DEFAULT '0' NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(brand_id) REFERENCES brands (id) ON DELETE SET NULL
);


CREATE TABLE incidents (
	id SERIAL NOT NULL, 
	dedup_key VARCHAR(200) NOT NULL, 
	title TEXT NOT NULL, 
	summary TEXT NOT NULL, 
	severity VARCHAR(20) NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	brand_id INTEGER, 
	article_id INTEGER, 
	actor_name VARCHAR(160) NOT NULL, 
	country VARCHAR(80) NOT NULL, 
	industry VARCHAR(80) NOT NULL, 
	opened_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	demo BOOLEAN DEFAULT '0' NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (dedup_key), 
	FOREIGN KEY(brand_id) REFERENCES brands (id) ON DELETE SET NULL, 
	FOREIGN KEY(article_id) REFERENCES articles (id) ON DELETE SET NULL
);


CREATE TABLE ioc_sightings (
	id SERIAL NOT NULL, 
	ioc_id INTEGER NOT NULL, 
	article_id INTEGER, 
	source VARCHAR(200) NOT NULL, 
	seen_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	context TEXT NOT NULL, 
	country VARCHAR(80) NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sighting UNIQUE (ioc_id, article_id, source), 
	FOREIGN KEY(ioc_id) REFERENCES iocs (id) ON DELETE CASCADE, 
	FOREIGN KEY(article_id) REFERENCES articles (id) ON DELETE CASCADE
);
