<?php

declare(strict_types=1);

/**
 * Configuration template for the oidanchor (Trust Anchor) module.
 *
 * Copy this file to your SimpleSAMLphp config directory as module_oidanchor.php
 * and adjust the values to your deployment.
 */
return [
    /*
     * The Entity Identifier of this Trust Anchor.
     * This becomes the iss and sub of the Entity Configuration JWT.
     * Must be the base URL of the service (no trailing slash).
     */
    'entity_id' => 'https://example.com',

    /*
     * Base URL used to construct federation endpoint URLs in the Entity Configuration.
     * Usually the same as entity_id.
     */
    'base_url' => 'https://example.com',

    /*
     * Path to the PEM-encoded RSA (or EC) private key used for signing federation objects.
     * Generated once and kept persistent — never rotated without republishing the JWKS.
     *
     * Generate an RSA-2048 key pair with:
     *   openssl genrsa -out oidanchor_module.key 2048
     *   openssl rsa -in oidanchor_module.key -pubout -out oidanchor_module.crt
     */
    'signing_key_file' => '/var/simplesamlphp/cert/oidanchor_module.key',

    /*
     * Passphrase for the private key, or null if the key is unencrypted.
     */
    'signing_key_passphrase' => null,

    /*
     * Secret that encrypts the federation private keys at rest in the database (AES-256-GCM, key
     * derived with HKDF). The key in signing_key_file is imported into the database on first use,
     * and every rotation generates a new key there, so without this secret the federation's root
     * signing keys sit in the database — and in its backups — as plain JSON.
     *
     * Use a long random value (at least 32 characters), e.g. `openssl rand -base64 48`, and keep
     * it out of the database and its backups. Existing plaintext keys are encrypted on first use
     * once it is set. Losing it makes the stored private keys unrecoverable (see docs/oidanchor.md).
     */
    'key_store_secret' => null,

    /*
     * Signature algorithm for all federation JWTs.
     * Supported: RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA
     */
    'signing_algorithm' => 'RS256',

    /*
     * Algorithms accepted when VERIFYING federation JWTs signed by other entities (subordinate
     * and intermediate statements during resolve, trust marks, delegations). Independent of
     * signing_algorithm, which is always accepted in addition. null = every asymmetric algorithm
     * listed above.
     * Example: ['RS256', 'PS256', 'ES256']
     */
    'verification_algorithms' => null,

    /*
     * Lifetime of the Entity Configuration JWT in seconds.
     * Defaults to 24 hours.
     */
    'entity_configuration_lifetime' => 86400,

    /*
     * List of Entity Identifiers of Immediate Superiors, which makes this entity an Intermediate
     * in their federations. Leave empty for a root Trust Anchor that has no superiors.
     * Example: ['https://federation.example.org']
     */
    'authority_hints' => [],

    /*
     * External Trust Anchors the /resolve endpoint also resolves trust chains to (besides this
     * entity itself): usually the Trust Anchors of the federations this entity is an Intermediate
     * in. Each maps the anchor's Entity Identifier to its federation JWKS, obtained out of band;
     * the anchor's Entity Configuration must be signed with one of these keys.
     * Example: ['https://federation.example.org' => ['keys' => [[ 'kty' => 'RSA', 'kid' => '...', ... ]]]]
     */
    'trust_anchors' => [],

    /*
     * Override the federation_fetch_endpoint URL advertised in the Entity Configuration JWT.
     * null = auto-compute as base_url + '/federation/fetch'.
     *
     * Set this explicitly when clean-URL Apache rewrites are not in place, e.g.:
     *   'federation_fetch_endpoint' => 'https://localhost/simplesaml/module.php/oidanchor/federation/fetch',
     */
    'federation_fetch_endpoint' => null,

    /*
     * Override the federation_list_endpoint URL advertised in the Entity Configuration JWT.
     * null = auto-compute as base_url + '/federation/list'.
     *
     * Set this explicitly when clean-URL Apache rewrites are not in place, e.g.:
     *   'federation_list_endpoint' => 'https://localhost/simplesaml/module.php/oidanchor/federation/list',
     */
    'federation_list_endpoint' => null,

    /*
     * Override the federation_collection_endpoint URL advertised in the Entity Configuration JWT.
     * null = auto-compute as base_url + '/federation/collection'.
     */
    'federation_collection_endpoint' => null,

    /*
     * Lifetime in seconds of Subordinate Statements issued by this TA.
     */
    'subordinate_statement_lifetime' => 86400,

    /*
     * Lifetime in seconds of the signed Trust Mark Status Response JWT returned by
     * the /trust_mark_status endpoint. This bounds how long a relying party may cache
     * a status answer; keep it short. Does NOT affect the lifetime of issued Trust Marks
     * themselves (those use the per-type default_lifetime or a per-issuance exp).
     */
    'trust_mark_status_response_lifetime' => 600,

    /*
     * Resolve endpoint (/oidanchor/resolve) settings. The http_* settings also apply to the
     * other outbound federation fetches (refreshing externally issued trust marks).
     */
    'resolve' => [
        // Maximum trust-chain depth the resolver will walk before failing (cycle/abuse guard).
        'max_chain_depth'      => 6,
        // cURL/Guzzle connect timeout, in seconds, for each outbound fetch.
        'http_connect_timeout' => 5,
        // Read timeout, in seconds, for each outbound fetch.
        'http_read_timeout'    => 5,
        // Lifetime in seconds applied to the exp claim of the signed Resolve Response JWT
        // (capped by the trust chain's own expiration).
        'response_lifetime'    => 600,
        // DEV ONLY: set false to skip TLS certificate verification when fetching entity
        // statements (e.g. a local mock leaf served with a self-signed certificate).
        // Leave true in production.
        'http_verify_tls'      => true,
        // Seconds a signed Resolve Response is reused for the same sub/trust_anchor/type
        // (never beyond its exp). 0 disables the cache.
        'cache_ttl'            => 300,
        // Resolutions per client IP per minute (cache hits are free). Over the limit the
        // endpoint answers 429 with Retry-After. 0 disables the limit. Behind a reverse proxy
        // every client shares the proxy's IP unless Symfony's trusted proxies are configured.
        'rate_limit'           => 30,
        // Outbound fetches (resolve, trust mark refresh) may only reach globally routable
        // addresses, so the public /resolve endpoint cannot be used to probe internal hosts.
        // DEV ONLY: set true when federation entities run on a private network.
        'allow_private_networks' => false,
    ],

    /*
     * Entity Collection endpoint (/federation/collection) settings.
     */
    'collection' => [
        // Most entities returned in one page; also the page size when the request has no limit.
        'max_page_size' => 100,
    ],

    /*
     * The SimpleSAMLphp cron tag on which periodic maintenance runs: interval-based signing-key
     * rotation (KMS rotation options), refreshing / re-issuing the trust marks published in
     * this TA's own Entity Configuration, and refreshing the entity collection (resolving every
     * active subordinate). None of this happens on public requests, so the cron
     * module must be enabled and run for this tag (it should run more often than the shortest
     * trust mark lifetime / rotation interval).
     */
    'cron_tag' => 'hourly',

    /*
     * Enable/disable the federation_fetch endpoint. When false, /federation/fetch (and /fetch)
     * answer 404 and federation_fetch_endpoint is not advertised in the Entity Configuration.
     * Note that a Trust Anchor without a fetch endpoint cannot serve the Subordinate Statements
     * that trust chains through it need.
     */
    'federation_fetch_endpoint_enabled' => true,

    /*
     * Enable/disable the federation_list endpoint. When false, /federation/list answers 404 and
     * federation_list_endpoint is not advertised in the Entity Configuration.
     */
    'federation_list_endpoint_enabled' => true,

    /*
     * Enable/disable the federation_collection endpoint. When false, /federation/collection
     * answers 404, federation_collection_endpoint is not advertised in the Entity Configuration,
     * and cron no longer resolves the subordinates to refresh the collection.
     */
    'federation_collection_endpoint_enabled' => true,

    /*
     * PDO DSN for the module database (subordinates, keys, trust marks, settings).
     * Only SQLite 3.25+ is supported for now: the schema setup uses SQLite-specific SQL.
     * The database holds the federation signing keys — set key_store_secret to encrypt them.
     */
    'database_dsn' => 'sqlite:/var/simplesamlphp/data/oidanchor.sqlite',

    'database_username' => null,
    'database_password' => null,

    /*
     * Federation Admin REST API (/api/v1/admin/...) — HTTP Basic credential.
     *
     * When both are set, the API accepts HTTP Basic auth with these values in addition to an
     * authenticated SimpleSAMLphp admin session. This is what the Federation Gateway BFF proxy
     * sends (it injects `Authorization: Basic base64(user:pass)` from its instance registry).
     * Leave either empty to keep the API session-only (Basic auth disabled).
     *
     * Use a long random password and serve the API over TLS — Basic auth sends it on every call.
     */
    'api_admin_username' => null,
    'api_admin_password' => null,

    /*
     * Extra origins (scheme://host[:port]) trusted for session-authenticated API writes.
     *
     * When the API is called with the SimpleSAMLphp admin session cookie instead of HTTP Basic,
     * POST/PUT/PATCH/DELETE requests are only accepted from this module's own origin (checked via
     * the Origin / Sec-Fetch-Site headers), which blocks cross-site request forgery. List an origin
     * here only if a reverse proxy makes the browser-facing origin differ from the one the module
     * sees, e.g. ['https://federation.example.org'].
     */
    'api_allowed_origins' => [],
];
