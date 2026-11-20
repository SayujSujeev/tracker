# Dark web and Tor policy checks

Disclosure sources are disabled until an administrator enables each one. Tor collection is also off until `TOR_ENABLED=true` and `TOR_PROXY_URL` points at the Docker `tor` service. The proxy is not published on the host.

Before enabling any source, and again before enabling Tor, confirm all of the following:

1. Legal and compliance have approved the source for defensive monitoring in the countries where Alshaya operates.
2. The source terms allow automated collection of the page that will be fetched.
3. The collector is limited to public victim-listing or advisory pages. It does not log in, register, solve challenges, run JavaScript, or download archives.
4. Stored fields are only the group name, victim name, claimed date, country, industry, a defanged link, the source name, and a brand match. Claims stay unverified.
5. Credential handling stores a count and a corporate domain. Mailbox names and passwords are redacted and are not kept.
6. Onion addresses are stored defanged. Clearnet collectors still drop raw `.onion` links.
7. A named owner reviews the source health after the first run and disables it if the content is broader than the approval.

The `tor` container is a SOCKS5h proxy for that collector only. It is not a general browsing service.
