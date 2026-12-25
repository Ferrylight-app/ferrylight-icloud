"""Conjunctive acceptance requirements. Future tests have no producer until reviewed."""
# The Rust harness names and installed/reference transcripts must match exactly.
TLS = "direct queries, lookup, deltas, TLS trust and hostname rejection, redirects, Secret Service isolation"
NETWORK = "network CLI, restart, ranges, integrity, isolation, redaction, expiry, logout and limits"
GUARDS = "network isolation, redirect policy, diagnostic and disk sentinels"
WRITE = "loopback conditional favorite, reconciliation and uncertain write refusal"
WIRE = "HTTPS library inventory, folder cursors and complete phase validation"
CACHE = "scoped offline queue, killed delta recovery and exact cursor replay"
MEDIA = "signed HTTPS batch refresh, scoped dedup, disk limit, killed resume and verified video"
FUZZ = {"edge_corpus": "1000000 edge-guided page and transaction mutations",
        "cli_corpus": "512 CLI argument and metadata mutations"}
OPERATIONS = {
    "mobile_https":"mobile profile reads, atomic membership, lost album reply and upload replay",
    "profiles":"isolated provider chain, two profile leases and malformed batch preflight",
    "dual_watch":"per-profile retry, dashboard redaction, interruption and dual cache restart",
    "retention_flags": "bounded TSV date, size, limit, changed confirmation and local restoration",
    "dashboard": "watch retry, cache restart, profile exclusion and dashboard cancellation",
    "automation_wire": "local approval UI, HTTP origin, expiry hook, timeout, SMTP refusal and recovery",
    "session_commands": "session subcommands and flags agree on status, diagnostics, vault and HTTPS effects",
    "vault_pair":"independent vaults, switch, offline recovery, expiry, revocation and reprovision",
    "login_https": "HTTPS frame binding, ADP permission, throttling and isolated sign-in",
    "challenge_https": "HTTPS device and SMS challenges, cooldown, invalid code, lock and trust",
    "sessions_https": "HTTPS vault denial, rotation, cross-process revocation and logout",

    "account_https": "HTTPS owner, changing participants and storage quota",
    "album_writes_https": "HTTPS album lifecycle, competing membership, partial acknowledgement and lost write",
    "mutations_https": "HTTPS scoped visibility, trash, restore and expunge with lost acknowledgements",
    "people_https": "HTTPS people, pets, memories and missing, expired or forbidden artwork",
    "upload_https": "HTTPS paired upload, resumed chunks, quota, lost commit and duplicate suppression",
    "retention_https": "HTTPS retention, exact delete list, complete copies and stale approval",
    "cleanup_https": "HTTPS cleanup, interrupted quarantine, ownership changes and no-clobber recovery",
}
MIRROR = "flat mirror adoption, Unicode, receipt pruning, stale edits and repeat"
PACKAGE = {
    "installed_retention_race": "installed Direct retention contention and owner isolation",
    "installed_direct":"installed direct SRP, device and SMS challenges, session rotation, download and conditional favorite",
    "installed_gateway":"installed gateway MFA, recovery, cancellation, upload reconciliation and conditional albums",
    "installed_host":"isolated installed Rust host, Kotlin consumer and filtered HTTPS resume",
    "installed_options":"66 option groups exercised in installed fixture scenarios",
    "mirror": MIRROR,
    "jpeg": "verified JPEG date derivative, conflicts and restart",
    "selection": "capture date routing, symlink rejection, Live naming and RAW selection",
    "mobile_fixture": "offline JPEG fixture, epoch, isolated album commands and no-clobber publication",
    "mobile_shapes": "17 noninteractive mobile command exit and stream presence checks",
    "routing": "routed directories, XMP-only, verified sidecars and custom resume suffix",
    "unsupported": "59 native flag rejections with no output files or vault",
    "batch": "serial account isolation, partial failure, watch stop and idempotent restart",
    "watch": "watch interval, fresh sessions and cancellation during HTTP and sleep",
    **OPERATIONS,
    "media": MEDIA,
    "sidecar_package": "installed metadata companions",
    "wire": WIRE, "cache": CACHE,
    "sdk": "MCP SDK lifecycle and inline pages",
    "mcp": "initialize, tools/list, tools/call, input restrictions, ping",
    "tls": TLS, "network": NETWORK, "guards": GUARDS, "sync": WRITE,
    "installed": "installed archive CLI and SDK checks complete",
}
REFERENCE = {
    "engine_conflicts":"216 engine combinations and eight exact conflict diagnostics without IO",
    "engine": "pinned CLI engine streams, status, indexing, media, disk and restart",
    "ref_mirror": MIRROR,
    "malformed_options": "173 malformed invocations across native clients and fixture adapters",
    "reference_options": "66 reference option effects, aliases and malformed inputs with no engine",
    "ref_batch": "upstream user defaults and overrides against ordered gateway plans",
    **{"debug_"+k:v for k,v in OPERATIONS.items()},
    "metadata": "24 normalized metadata projections against build_metadata",
    "ref_media": MEDIA,
    "filenames": "collision suffix, extensionless and Live filenames against upstream",
    "sidecars": "EXIF and XMP round trips against piexif and upstream metadata",
    "wire_reference": WIRE, "cache_reference": CACHE,
    "provider": "zone, hierarchy, counts and ordered phase IDs against pinned PhotosService and PhotoAlbum",
    "versions": "54 version selections against PhotoAsset.versions",
    "transfers": "12 binary transfers against download_response_to_path with explicit append policy",
    "flags": "66 option groups and aliases against upstream parser",
    "parser": "26 CLI statuses against icloudpd parser with engine stubbed",
    "combos": "108 filter combinations against where_builder",
    "modes": "120 dry-run and filename modes with parser statuses and no media writes",
    "predicates": "16 selected ID comparisons against where_builder",
    "reference_tls": TLS, "reference_sync": WRITE,
}

# Comparisons are earned only by the sealed observation validator.
GAPS = {
    "security": "Verify complete scans, fixture disposition and any configured additional approval",
}

REQUIRE = {
    "page": "golden malformed_and_ambiguous_manifests failures_never_contain_payload_and_do_not_advance",
    "stdio": "sdk mcp",
    "login": "login_https debug_login_https no_implicit_retries_or_unrequested_fallback",
    "challenge": "challenge_https debug_challenge_https sms_code_result_is_scoped_to_the_active_challenge",
    "sessions": "android_vault vault_pair debug_vault_pair authenticated_revocation_and_expiry_are_terminal sessions_https debug_sessions_https tls logout_is_terminal_even_on_store_failure",
    "account": "account_https debug_account_https usage_accounts_for_quota_and_owner",
    "zones": "wire wire_reference provider tls scoped_pagination_delta_and_version_priority",
    "albums": "wire wire_reference provider album_hierarchy_and_tombstones_are_atomic",
    "album_writes": "album_writes_https debug_album_writes_https album_edit_conflicts_leave_members_and_token_unchanged",
    "people": "people_https debug_people_https groups_keep_only_visible_assets_and_separate_kinds",
    "crawl": "wire wire_reference provider tls follows_markers_preserving_duplicates_and_counting_tombstones",
    "delta": "cache cache_reference transfer::directory::linux::tests::state_replacement_crashes tls refresh_uses_checkpoint_and_rolls_back_a_failed_transaction",
    "variants": "media ref_media versions scoped_pagination_delta_and_version_priority",
    "metadata": "sidecar_package sidecars metadata visibility_metadata_and_smart_filters",
    "download": "media ref_media guards transfers network reconnect_preserves_only_valid_ranges",
    "upload": "upload_https debug_upload_https paired_upload_resume_and_uncertain_commit quota_denial_and_expiry_abort_before_commit",
    "dedup": "media ref_media filenames scoped_duplicate_must_match_all_evidence",
    "mutations": "mutations_https debug_mutations_https sync reference_sync explicit_changes_are_scoped_and_atomic",
    "retention": "retention_https debug_retention_https retention_only_plans_complete_old_items",
    "cleanup": "cleanup_https debug_cleanup_https no_cleanup_without_two_complete_scans_and_unchanged_unique_copy",
    "offline": "cache cache_reference transfer::directory::linux::tests::state_replacement_crashes paired_upload_resume_and_uncertain_commit",
    "mobile_cli": "parity_mobile_cli mobile_https debug_mobile_https mobile_fixture mobile_shapes session_commands debug_session_commands cli_list_read_verify_and_reject",
    "options": "parity_options engine_conflicts engine installed_options mirror ref_mirror malformed_options jpeg selection reference_options retention_flags debug_retention_flags routing unsupported ref_batch batch watch flags parser predicates combos modes reference_tls tests::offset_boundaries",
    "automation": "parity_automation profiles debug_profiles dual_watch debug_dual_watch dashboard debug_dashboard automation_wire debug_automation_wire batch watch cancellation_reaps_a_stalled_request_without_revoking_the_session",
    "isolation": ("guards network tls checkpoint_keys_partition_identical_resources_by_owner_and_origin "
                  "rejects_misbound_origins_and_sessions_before_io client::cloud::tests::reusing_a_profile_name_does_not_authorize_an_old_snapshot"),
    "redaction": "package_scan reference_scan guards tls failures_never_contain_payload_and_do_not_advance",
    "paths": ("guards rejects_symlink_ancestors_and_parent_escape publish_only_verified_bytes_without_clobbering "
              "transfer::directory::linux::tests::pinned_root_survives_replacement"),
    "redirects": "guards tls network client::tests::address_is_pinned_before_connections",
    "resources": "concurrent_budget_survives_cancellation_waves client::http::tests::aggregate_body_reservations_release_on_failure network refusal_limits_and_cancellation_during_transfer inputs_cannot_expand_catalog_beyond_the_page_limit",
    "integrity": ("transfer::directory::linux::tests::crash_boundaries resume_restart_and_integrity "
                  "corrupt_partial_cannot_commit publish_only_verified_bytes_without_clobbering network"),
    "fuzz": "edge_corpus cli_corpus mutations_are_deterministic_and_fail_atomically truncated_and_mutated_inputs_are_total",
    "security": "android_vault jvm_scan security_reports guards tls package_scan reference_scan",
    "platform": "device_aar device_direct device_ffi jvm_ffi offline_apk chromium android webview replay_device",
    "performance": "paired four_runtimes stable_cross device_budget",
    "package": "archive installed installed_host installed_direct installed_retention_race installed_gateway network guards tls sdk mcp sync",
}
