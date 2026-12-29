# Reference parity ledger

Pinned source `5e0e02b18a87cf407dfc44e5a68cfbe238f279a4`. Locations are review candidates by responsibility. **Open** means equivalence has not been demonstrated. A passing related suite does not close a row. Record the exact test name or fixture with each verified status. Module entries inventory definitions, including private helpers. Nested implementation details belong to their enclosing definition.

## Regression methods

| Reference method | Candidate | Status / evidence |
|---|---|---|
| test_beta_completion.py:38 Interop.test_default_install_targets | installers.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_completion.py:50 Interop.test_preserve_custom_config | installers.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_completion.py:65 Interop.test_hermes_merge | installers.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_completion.py:81 Interop.test_alias_preserves_original_name | registry.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_completion.py:94 Interop.test_no_change_keeps_session | registry.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_completion.py:104 Interop.test_partial_sync | registry.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_completion.py:119 Interop.test_join | pipes.mbt | Verified · catalog sampling, joins and sort flags |
| test_beta_completion.py:125 Interop.test_sort | pipes.mbt | Verified · catalog sampling, joins and sort flags |
| test_beta_completion.py:131 Interop.test_catalog | broker.mbt | Verified · catalog sampling, joins and sort flags |
| test_beta_completion.py:141 Interop.test_anchors | regex.mbt | Verified · portable regex syntax, Unicode decimals and anchors |
| test_beta_completion.py:148 Interop.test_ipv6 | gateway.mbt | Verified · conformance/http_boundary.py |
| test_beta_completion.py:160 Interop.test_stdio_pipe | transport.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_completion.py:173 Interop.test_stdio_timeout | transport.mbt | Open |
| test_beta_completion.py:181 Interop.test_http_expired_session | transport.mbt | Open |
| test_beta_contracts.py:55 GatewayContracts.test_compat_schema_before_dispatch | gateway.mbt | Verified · conformance/gateway_calls.py and stdio_boundary.py |
| test_beta_contracts.py:61 GatewayContracts.test_guard_both_modes | gateway.mbt | Verified · conformance/gateway_calls.py and stdio_boundary.py |
| test_beta_contracts.py:68 GatewayContracts.test_delta_and_approval | auth.mbt, recovery.mbt | Open |
| test_beta_contracts.py:85 GatewayContracts.test_unknown_result_terminal | auth.mbt, recovery.mbt | Open |
| test_beta_contracts.py:94 GatewayContracts.test_native_find_then_approve | gateway.mbt | Verified · conformance/gateway_calls.py and stdio_boundary.py |
| test_beta_contracts.py:104 GatewayContracts.test_registry_revisions | registry.mbt | Open |
| test_beta_contracts.py:120 GatewayContracts.test_rpc_error_isolation | gateway.mbt | Open |
| test_beta_contracts.py:136 GatewayContracts.test_policy_validation | gateway.mbt | Verified · conformance/http_boundary.py and redact gateway logs before output |
| test_beta_contracts.py:142 GatewayContracts.test_skill_paths | cli.mbt | Verified · conformance/stdio_boundary.py and gateway URLs, TTL bounds, namespaces and union skill fields |
| test_beta_contracts.py:156 GatewayContracts.test_key_separation | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| test_beta_contracts.py:166 CoreContracts.test_per_parameter | verify.mbt | Verified · parameter guards and dynamic approvals block before writes |
| test_beta_contracts.py:179 CoreContracts.test_guard_vm | guards.mbt | Verified · nested guard comparison order and membership domains |
| test_beta_contracts.py:189 CoreContracts.test_nested_membership_is_order_independent | guards.mbt | Verified · nested guard comparison order and membership domains |
| test_beta_contracts.py:205 CoreContracts.test_invalid_tool_schema_at_construction | broker, verify.mbt | Verified · reject invalid tool schemas at construction and preserve strict predicates |
| test_beta_contracts.py:214 CoreContracts.test_schema_contracts | registration.mbt, schema.mbt | Verified · schema annotations, unsupported assertions, recursion and decimal multiples |
| test_beta_contracts.py:222 CoreContracts.test_budget_and_literals | verify.mbt, pipes.mbt | Verified · strict pipeline literals, Unicode line budgets and plan limits |
| test_beta_contracts.py:231 CoreContracts.test_rollback_and_argument_identity | broker.mbt | Open |
| test_beta_contracts.py:246 CoreContracts.test_cas | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| test_beta_contracts.py:261 CoreContracts.test_regex | regex.mbt | Verified · portable regex syntax, Unicode decimals and anchors |
| test_beta_contracts.py:269 CoreContracts.test_gate | policies.mbt, autogate.mbt | Verified · policy arrays, metadata inference and live risk overrides |
| test_beta_contracts.py:276 CoreContracts.test_config | broker.mbt | Open |
| test_beta_contracts.py:285 CoreContracts.test_enum_tokens | tiered.mbt | Verified · tiered extraction conflicts and typed domains |
| test_beta_contracts.py:293 CoreContracts.test_transports | transport.mbt | Open |
| test_beta_invariants.py:56 Invariants.test_http_body | gateway.mbt | Verified · conformance/http_boundary.py |
| test_beta_invariants.py:77 Invariants.test_session_refresh | transport.mbt | Open |
| test_beta_invariants.py:90 Invariants.test_mode_binding | queue.mbt, broker.mbt | Verified · conformance/gateway_calls.py |
| test_beta_invariants.py:102 Invariants.test_cache_labels_without_repeating_write | broker.mbt | Verified · write cache keeps current labels, rejects unavailable results and compensates terminal errors |
| test_beta_invariants.py:113 Invariants.test_annotation_pin | broker.mbt | Open |
| test_beta_invariants.py:121 Invariants.test_schema_traversal | autogate.mbt | Verified · AutoGate follows schema metadata and structural keywords |
| test_beta_invariants.py:129 Invariants.test_assignment_conflict | tiered.mbt | Verified · tiered extraction conflicts and typed domains |
| test_beta_invariants.py:136 Invariants.test_init_symlink | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_beta_invariants.py:146 Invariants.test_key_rotation | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| test_beta_invariants.py:152 Invariants.test_bad_key | cas_sql.mbt | Verified · reject malformed master keys and separate colon session IDs |
| test_beta_invariants.py:159 Invariants.test_invalid_token | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_beta_invariants.py:166 Invariants.test_lazy_pin | gateway.mbt, catalog.mbt | Verified · conformance/gateway_calls.py |
| test_beta_invariants.py:176 Invariants.test_alias | registry.mbt | Verified · registry rollback, source generations and alias separation |
| test_beta_invariants.py:182 Invariants.test_handler_cleanup | broker.mbt | Open |
| test_beta_invariants.py:189 Invariants.test_regex | regex.mbt | Verified · portable regex syntax, Unicode decimals and anchors |
| test_beta_invariants.py:198 Invariants.test_invalid_plan_no_approval | auth.mbt, recovery.mbt | Open |
| test_beta_invariants.py:205 Invariants.test_enum | tiered.mbt | Verified · tiered extraction conflicts and typed domains |
| test_beta_invariants.py:209 Invariants.test_nested_enum | extraction.mbt | Verified · explicit gateway fields, duplicates, depth and finite output |
| test_beta_invariants.py:213 Invariants.test_merge | merge.mbt | Verified · merge clients twice preserving sibling servers and comments |
| test_beta_invariants.py:228 Invariants.test_urls | installers, policies.mbt | Verified · gateway URLs, TTL bounds, namespaces and union skill fields |
| test_beta_invariants.py:233 Invariants.test_expiry | broker.mbt | Open |
| test_beta_invariants.py:240 Invariants.test_tombstones | registry.mbt | Open |
| test_beta_invariants.py:246 Invariants.test_depth | extraction.mbt | Verified · explicit gateway fields, duplicates, depth and finite output |
| test_beta_invariants.py:252 Invariants.test_ttl | installers, policies.mbt | Verified · gateway URLs, TTL bounds, namespaces and union skill fields |
| test_beta_invariants.py:257 Invariants.test_ephemeral_tokens | gateway.mbt, catalog.mbt | Verified · conformance/gateway_calls.py |
| test_beta_invariants.py:265 Invariants.test_notification | gateway.mbt | Verified · RPC envelope, notifications and header agreement |
| test_beta_invariants.py:272 Invariants.test_partial_union | verify.mbt | Verified · planner options, partial branch types and join budget |
| test_beta_invariants.py:280 Invariants.test_stdio_decode | transport.mbt | Open |
| test_beta_invariants.py:287 Invariants.test_redirect | transport.mbt | Open |
| test_beta_invariants.py:293 Invariants.test_namespace | registry.mbt | Open |
| test_beta_invariants.py:299 Invariants.test_skill_policy | skillforge.mbt | Open |
| test_beta_invariants.py:305 Invariants.test_outputs | cli.mbt | Verified · conformance/stdio_boundary.py and gateway URLs, TTL bounds, namespaces and union skill fields |
| test_beta_invariants.py:311 Invariants.test_bootstrap | cli.mbt | Verified · conformance/stdio_boundary.py and gateway URLs, TTL bounds, namespaces and union skill fields |
| test_beta_invariants.py:318 Invariants.test_approval_reservation | auth.mbt, recovery.mbt | Open |
| test_beta_invariants.py:346 Invariants.test_public_uds_parent | unix.mbt | Verified · conformance/unix.sh |
| test_beta_invariants.py:356 Invariants.test_serve_host | cli.mbt | Verified · conformance/stdio_boundary.py and gateway URLs, TTL bounds, namespaces and union skill fields |
| test_beta_invariants.py:361 Invariants.test_direct_http | transport.mbt | Open |
| test_beta_invariants.py:369 Invariants.test_legacy_approval_upgrade | queue.mbt | Verified · conformance/sqlite_interop.py |
| test_beta_invariants.py:387 Invariants.test_abandoned_reservation | auth.mbt, recovery.mbt | Open |
| test_beta_invariants.py:395 Invariants.test_metadata | policies.mbt, autogate.mbt | Verified · policy arrays, metadata inference and live risk overrides |
| test_beta_invariants.py:410 Invariants.test_spill_expiry | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| test_beta_invariants.py:424 Invariants.test_short_reservation | queue.mbt | Verified · conformance/sqlite_interop.py |
| test_beta_invariants.py:434 Invariants.test_busy_approval | auth.mbt, recovery.mbt | Open |
| test_beta_invariants.py:443 Invariants.test_http_close | gateway.mbt | Verified · conformance/http_boundary.py |
| test_beta_invariants.py:464 Invariants.test_cas_ttl | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_beta_invariants.py:469 Invariants.test_state_links | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_beta_invariants.py:480 Invariants.test_db_links | sqlite.mbt | Verified · registry rejects links including dangling journal paths |
| test_beta_invariants.py:489 Invariants.test_duplicate_fields | extraction.mbt | Verified · explicit gateway fields, duplicates, depth and finite output |
| test_beta_invariants.py:493 Invariants.test_enum_assignments | tiered.mbt | Verified · tiered extraction conflicts and typed domains |
| test_beta_invariants.py:498 Invariants.test_enum_empty | tiered.mbt | Verified · tiered extraction conflicts and typed domains |
| test_beta_invariants.py:505 Invariants.test_config_scope | merge.mbt | Verified · merge clients twice preserving sibling servers and comments |
| test_beta_invariants.py:517 Invariants.test_stdio_before_dispatch | transport.mbt | Open |
| test_beta_invariants.py:524 Invariants.test_stdio_definition | transport.mbt | Open |
| test_beta_invariants.py:536 Invariants.test_snapshot | broker.mbt | Open |
| test_beta_invariants.py:547 Invariants.test_enum_canonical | extraction.mbt | Verified · explicit gateway fields, duplicates, depth and finite output |
| test_beta_invariants.py:552 Invariants.test_ascii_numeric | extraction.mbt | Verified · portable regex syntax, Unicode decimals and anchors |
| test_beta_invariants.py:558 Invariants.test_extract_type | verify.mbt | Verified · parameter guards and dynamic approvals block before writes |
| test_beta_invariants.py:565 Invariants.test_nested_cli | cli.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_invariants.py:573 Invariants.test_error_message | broker.mbt | Open |
| test_beta_invariants.py:580 Invariants.test_bad_session | events.mbt | Verified · SSE handles arbitrary chunk boundaries and validates session headers |
| test_beta_invariants.py:589 Invariants.test_stdio_cleanup | transport.mbt | Open |
| test_beta_invariants.py:601 Invariants.test_keep_live_disk_entry | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| test_beta_invariants.py:616 Invariants.test_state_fifo | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_beta_invariants.py:625 Invariants.test_transaction_rollback | broker.mbt | Open |
| test_beta_invariants.py:631 Invariants.test_nested_installer | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_beta_invariants.py:641 Invariants.test_live_token_store_replacement | auth.mbt | Verified · conformance/http_boundary.py |
| test_beta_invariants.py:651 Invariants.test_refused_pin_is_non_destructive | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| test_beta_invariants.py:668 Invariants.test_decoded_conflicts | tiered.mbt | Verified · tiered extraction conflicts and typed domains |
| test_beta_invariants.py:675 Invariants.test_session_partition | cas_sql.mbt | Verified · reject malformed master keys and separate colon session IDs |
| test_beta_invariants.py:680 Invariants.test_summary_pin | broker.mbt | Open |
| test_beta_invariants.py:688 Invariants.test_close_after_success | broker.mbt | Open |
| test_beta_invariants.py:696 Invariants.test_interrupt_recovery | auth.mbt, recovery.mbt | Open |
| test_beta_invariants.py:702 Invariants.test_lock_check | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_beta_invariants.py:707 Invariants.test_schema_hints | autogate.mbt | Verified · AutoGate follows schema metadata and structural keywords |
| test_beta_invariants.py:712 Invariants.test_text_null | tiered.mbt | Verified · tiered extraction conflicts and typed domains |
| test_beta_invariants.py:717 Invariants.test_unsupported_constraints | registration.mbt, schema.mbt | Verified · schema annotations, unsupported assertions, recursion and decimal multiples |
| test_beta_invariants.py:722 Invariants.test_signed_fallback | extraction.mbt | Verified · portable regex syntax, Unicode decimals and anchors |
| test_beta_invariants.py:725 Invariants.test_empty_line | broker.mbt | Verified · catalog sampling, joins and sort flags |
| test_beta_invariants.py:728 Invariants.test_notification_transport | gateway.mbt | Verified · RPC envelope, notifications and header agreement |
| test_beta_invariants.py:732 Invariants.test_stdio_recover | transport.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_invariants.py:742 Invariants.test_help_without_state | cli.mbt | Verified · conformance/stdio_boundary.py |
| test_beta_invariants.py:749 Invariants.test_revision | registry.mbt | Open |
| test_beta_invariants.py:752 Invariants.test_empty_port | installers, policies.mbt | Verified · gateway URLs, TTL bounds, namespaces and union skill fields |
| test_beta_invariants.py:756 Invariants.test_sse_frames | events.mbt | Verified · SSE handles arbitrary chunk boundaries and validates session headers |
| test_beta_invariants.py:763 Invariants.test_stop_before_or_during_serve | broker.mbt | Open |
| test_beta_invariants.py:776 Invariants.test_state_limits_and_failed_token_save | auth.mbt | Open |
| test_beta_invariants.py:788 Invariants.test_untrusted_field_names | ranking.mbt | Verified · untrusted schema omits nonprintable and oversized field names |
| test_beta_invariants.py:802 Invariants.test_discovery_shared_deadline | ranking.mbt | Open |
| test_beta_invariants.py:810 Invariants.test_list_expiry_snapshot | broker.mbt | Open |
| test_beta_reliability.py:70 Reliability.test_ambiguous_replies | broker.mbt | Open |
| test_beta_reliability.py:85 Reliability.test_native_uncertain | broker.mbt | Open |
| test_beta_reliability.py:97 Reliability.test_disconnected_read | broker.mbt | Open |
| test_beta_reliability.py:104 Reliability.test_policy_and_session | policies.mbt | Open |
| test_beta_reliability.py:118 Reliability.test_policy_types_and_toml | policies.mbt | Verified · policy scope names, unknown fields, typed settings and guard operands |
| test_beta_reliability.py:130 Reliability.test_dead_owner | queue.mbt | Verified · conformance/sqlite_interop.py |
| test_beta_reliability.py:147 Reliability.test_execution_recovery | queue.mbt | Verified · conformance/sqlite_interop.py |
| test_beta_reliability.py:162 Reliability.test_read_only_doctor_and_uds | doctor.mbt, unix.mbt | Verified · conformance/state_boundary.py and unix.sh |
| test_beta_reliability.py:176 Reliability.test_auth_and_installer | installers.mbt | Open |
| test_beta_reliability.py:187 Reliability.test_sse_unicode | events.mbt | Verified · SSE handles arbitrary chunk boundaries and validates session headers |
| test_beta_reliability.py:196 Reliability.test_vault_error_chain | extensions.mbt | Verified · vault isolates handler failures and deep inputs |
| test_beta_reliability.py:212 Reliability.test_expired_session | broker.mbt | Open |
| test_beta_reliability.py:224 Reliability.test_regex | regex.mbt | Verified · portable regex syntax, Unicode decimals and anchors |
| test_cli_i18n.py:34 TestCLIBilingual.test_message_catalog_parity_and_hygiene | i18n.mbt | Verified · conformance/cli_reference.py and native bilingual catalog parity and hygiene |
| test_cli_i18n.py:43 TestCLIBilingual.test_default_en_does_not_create_state_dir | i18n.mbt | Verified · conformance/cli_reference.py and native bilingual catalog parity and hygiene |
| test_cli_i18n.py:55 TestCLIBilingual.test_set_and_persist_id_and_en | i18n.mbt | Verified · conformance/cli_reference.py and native bilingual catalog parity and hygiene |
| test_cli_i18n.py:91 TestCLIBilingual.test_precedence_cli_flag_over_env_over_config | i18n.mbt | Verified · conformance/cli_reference.py and native bilingual catalog parity and hygiene |
| test_cli_i18n.py:115 TestCLIBilingual.test_invalid_language_rejected_without_overwriting_saved_config | i18n.mbt | Verified · conformance/cli_reference.py and native bilingual catalog parity and hygiene |
| test_cli_i18n.py:136 TestCLIBilingual.test_corrupt_and_oversized_config_fall_back_safely | i18n.mbt | Verified · conformance/cli_reference.py and native bilingual catalog parity and hygiene |
| test_cli_i18n.py:154 TestCLIBilingual.test_symlink_config_rejected_on_write_and_ignored_on_read | i18n.mbt | Verified · conformance/cli_reference.py and native bilingual catalog parity and hygiene |
| test_cli_i18n.py:173 TestCLIBilingual.test_doctor_and_run_unaffected_after_setting_id | i18n.mbt | Verified · conformance/cli_reference.py and native bilingual catalog parity and hygiene |
| test_cli_i18n.py:190 TestCLIBilingual.test_bind_missing_target_localized_and_lang_flag_before_double_dash | i18n.mbt | Verified · conformance/cli_reference.py and native bilingual catalog parity and hygiene |
| test_conformance.py:15 Conformance.test_reference | conformance_wbtest.mbt | Verified · reference vectors |
| test_conformance.py:18 Conformance.test_planned | conformance_wbtest.mbt | Verified · reference vectors |
| test_gateway_boundaries.py:48 Boundaries.test_guard_order | guards.mbt | Verified · nested guard comparison order and membership domains |
| test_gateway_boundaries.py:59 Boundaries.test_confidentiality | gateway.mbt | Open |
| test_gateway_boundaries.py:70 Boundaries.test_untrusted_schema_view | ranking.mbt | Verified · untrusted schema projection preserves property names and validation |
| test_gateway_boundaries.py:81 Boundaries.test_stale_approval | gateway.mbt, catalog.mbt | Verified · conformance/gateway_calls.py |
| test_gateway_boundaries.py:92 Boundaries.test_namespace | policies.mbt | Verified · policy scope names, unknown fields, typed settings and guard operands |
| test_gateway_boundaries.py:102 Boundaries.test_legacy_negotiation | gateway.mbt | Open |
| test_gateway_boundaries.py:121 Boundaries.test_integrity_reload | gateway.mbt | Verified · catalog refresh keeps registers and taint while policy changes invalidate trust |
| test_gateway_boundaries.py:128 Boundaries.test_persistent_doctor | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_gateway_boundaries.py:146 Boundaries.test_union | broker.mbt | Verified · template checks before writes and strict union slice bounds |
| test_gateway_boundaries.py:153 Boundaries.test_blank_lines | extraction.mbt | Verified · explicit gateway fields, duplicates, depth and finite output |
| test_gateway_boundaries.py:160 Boundaries.test_utf8 | events.mbt | Verified · SSE handles arbitrary chunk boundaries and validates session headers |
| test_gateway_boundaries.py:169 Boundaries.test_compat_reload | gateway.mbt | Open |
| test_gateway_boundaries.py:182 Boundaries.test_optional_namespace | broker.mbt | Verified · template checks before writes and strict union slice bounds |
| test_gateway_boundaries.py:186 Boundaries.test_template | broker.mbt | Verified · template checks before writes and strict union slice bounds |
| test_gateway_boundaries.py:192 Boundaries.test_headers | skillforge, gateway.mbt | Verified · safe generated skill text and loopback authority parsing |
| test_gateway_boundaries.py:202 Boundaries.test_methods | gateway.mbt | Verified · conformance/http_boundary.py |
| test_gateway_boundaries.py:224 Boundaries.test_approval_lifecycle | gateway.mbt, catalog.mbt | Verified · conformance/gateway_calls.py |
| test_gateway_boundaries.py:236 Boundaries.test_legacy_metadata_fallback_and_noop_sync | registry.mbt | Open |
| test_gateway_boundaries.py:252 Boundaries.test_policy_switch_and_recovery | gateway.mbt | Verified · catalog refresh keeps registers and taint while policy changes invalidate trust |
| test_gateway_boundaries.py:261 Boundaries.test_old_handles_cannot_restore_obsolete_trust | gateway.mbt | Verified · catalog refresh keeps registers and taint while policy changes invalidate trust |
| test_gateway_boundaries.py:280 Boundaries.test_template_rejected_before_write | broker.mbt | Verified · template checks before writes and strict union slice bounds |
| test_gateway_boundaries.py:287 Boundaries.test_unbind_legacy_namespace_with_old_policy | catalog.mbt | Verified · conformance/sqlite_interop.py |
| test_gateway_boundaries.py:297 Boundaries.test_compat_validation_still_uses_original_schema | gateway.mbt, catalog.mbt | Verified · conformance/gateway_calls.py |
| test_gateway_defaults.py:11 GatewayDefaults.test_generated_skill_omits_prose | skillforge, gateway.mbt | Verified · safe generated skill text and loopback authority parsing |
| test_gateway_defaults.py:22 GatewayDefaults.test_destination_policy | policies.mbt | Open |
| test_gateway_defaults.py:36 GatewayDefaults.test_redirect_denied | transport.mbt | Open |
| test_gateway_defaults.py:42 GatewayDefaults.test_alias_exhaustion | cas.mbt | Verified · bounded registers and source-sensitive deduplication |
| test_gateway_execution.py:39 ExecutionTests.test_stdio_peer_ping_does_not_answer_call | transport.mbt | Open |
| test_gateway_execution.py:63 ExecutionTests.test_timeout_retry_after_approval | auth.mbt, recovery.mbt | Open |
| test_gateway_execution.py:91 ExecutionTests.test_post_write_failure_is_not_retried | broker.mbt | Verified · write cache keeps current labels, rejects unavailable results and compensates terminal errors |
| test_gateway_execution.py:102 ExecutionTests.test_extraction | extraction.mbt | Verified · explicit gateway fields, duplicates, depth and finite output |
| test_gateway_execution.py:113 ExecutionTests.test_injected_extractor | extraction.mbt | Verified · explicit gateway fields, duplicates, depth and finite output |
| test_gateway_execution.py:119 ExecutionTests.test_policy_typos | policies.mbt | Verified · policy scope names, unknown fields, typed settings and guard operands |
| test_gateway_execution.py:127 ExecutionTests.test_live_policy | gateway.mbt | Verified · conformance/gateway_calls.py and stdio_boundary.py |
| test_gateway_execution.py:148 ExecutionTests.test_session_quota_isolation | gateway.mbt | Verified · per principal session quota and idle expiration |
| test_gateway_execution.py:161 ExecutionTests.test_approval_retry_and_protocol | queue.mbt, broker.mbt | Verified · conformance/gateway_calls.py |
| test_gateway_execution.py:181 ExecutionTests.test_parallel_token_updates | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_gateway_integration.py:36 GatewayIntegration.test_json_install_preserves_other_servers_and_inputs | installers.mbt | Verified · conformance/stdio_boundary.py |
| test_gateway_integration.py:46 GatewayIntegration.test_failed_install | installers.mbt | Open |
| test_gateway_integration.py:59 GatewayIntegration.test_adapter_pages_and_cycle | gateway.mbt | Open |
| test_gateway_integration.py:66 GatewayIntegration.test_stdio_notification_and_cursor | gateway.mbt | Verified · conformance/stdio_boundary.py |
| test_gateway_integration.py:85 GatewayIntegration.test_legacy_call_error_both_modes | gateway.mbt | Open |
| test_gateway_integration.py:115 GatewayIntegration.test_sync_and_catalog | gateway.mbt | Verified · conformance/gateway_calls.py and stdio_boundary.py |
| test_gateway_integration.py:129 GatewayIntegration.test_cli_sync_errors | registry.mbt | Verified · conformance/stdio_boundary.py |
| test_gateway_vnext.py:197 TestACTPGatewayVNext.test_01_keyring_hkdf_and_permissions | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| test_gateway_vnext.py:224 TestACTPGatewayVNext.test_02_http_security_dual_era_and_auth | gateway.mbt | Verified · conformance/http_boundary.py and redact gateway logs before output |
| test_gateway_vnext.py:355 TestACTPGatewayVNext.test_03_universal_binding_http_stdio_delta_and_dual_endpoints | gateway.mbt, transport.mbt | Verified · conformance/bridge_reference.py runs original assertions |
| test_gateway_vnext.py:519 TestACTPGatewayVNext.test_04_approval_unknown_state_on_transport_drop | auth.mbt, recovery.mbt | Open |
| test_gateway_vnext.py:548 TestACTPGatewayVNext.test_05_persistent_cas_recovery_across_restart | cas_sql.mbt | Verified · conformance/sqlite_interop.py s_persist |
| test_gateway_vnext.py:576 TestACTPGatewayVNext.test_06_stdio_mcp_server_and_uds | unix.mbt | Verified · conformance/unix.sh and stdio_boundary.py |
| test_gateway_vnext.py:616 TestACTPGatewayVNext.test_07_skillforge_prompt_injection_installers_doctor_and_cli | installers.mbt | Open |
| test_gateway_vnext.py:655 TestACTPGatewayVNext.test_08_cli_bind_argument_orders_and_invalid_scheme | gateway.mbt | Verified · conformance/gateway_calls.py and stdio_boundary.py |
| test_group_count.py:15 GroupCount.test_collisions | pipes.mbt | Verified · group count collisions and compatible keys |
| test_group_count.py:26 GroupCount.test_compatible_keys | pipes.mbt | Verified · group count collisions and compatible keys |
| test_live_benchmark.py:9 LiveScoring.test_strict_payload | unmapped | Open |
| test_live_benchmark.py:15 LiveScoring.test_rejections_and_no_retry_after_write | unmapped | Open |
| test_mcp_schema_bridge.py:47 SchemaCases.test_parallel_shaped_union_and_refs | registration.mbt, schema.mbt | Verified · MCP schema bridge fixtures |
| test_mcp_schema_bridge.py:55 SchemaCases.test_composition_semantics | registration.mbt, schema.mbt | Verified · MCP schema bridge fixtures |
| test_mcp_schema_bridge.py:64 SchemaCases.test_collection_constraints | registration.mbt, schema.mbt | Verified · MCP schema bridge fixtures |
| test_mcp_schema_bridge.py:75 SchemaCases.test_draft7 | registration.mbt, schema.mbt | Verified · MCP schema bridge fixtures |
| test_mcp_schema_bridge.py:81 SchemaCases.test_no_remote_refs_or_budget_bypass | verify.mbt | Verified · schema annotations, unsupported assertions, recursion and decimal multiples |
| test_mcp_schema_bridge.py:91 SchemaCases.test_differential_with_jsonschema_if_installed | installers.mbt | Verified · 128 draft 2020-12 validator comparisons |
| test_mcp_schema_bridge.py:229 BridgeCases.test_modern_json_end_to_end | gateway.mbt, transport.mbt | Verified · conformance/bridge_reference.py runs original assertions |
| test_mcp_schema_bridge.py:234 BridgeCases.test_legacy_session_sse_end_to_end | gateway.mbt, transport.mbt | Verified · conformance/bridge_reference.py runs original assertions |
| test_mcp_schema_bridge.py:240 BridgeCases.test_native_validation_and_approved_execution | gateway.mbt, transport.mbt | Verified · conformance/bridge_reference.py runs original assertions |
| test_mcp_schema_bridge.py:256 BridgeCases.test_upstream_tool_error_preserved | gateway.mbt, transport.mbt | Verified · conformance/bridge_reference.py runs original assertions |
| test_numeric_order.py:7 NumericOrder.test_exact_order | pipes.mbt | Verified · numeric and signed plan regressions |
| test_planning.py:10 PlanningTests.test_compatibility | verify.mbt | Open |
| test_planning.py:22 PlanningTests.test_preflight | verify.mbt | Verified · planner options, partial branch types and join budget |
| test_planning.py:47 PlanningTests.test_limits | verify.mbt | Open |
| test_planning.py:62 PlanningTests.test_dynamic_and_strict | verify.mbt | Verified · planner options, partial branch types and join budget |
| test_planning.py:73 PlanningTests.test_fusion_differential | broker.mbt | Verified · seed 13 filter fusion differential |
| test_planning.py:92 PlanningTests.test_join_budget | verify.mbt | Verified · planner options, partial branch types and join budget |
| test_planning.py:99 LabelModelTests.test_reader_and_integrity_product | broker.mbt | Verified · reader and integrity Cartesian product |
| test_policy_defaults.py:7 PolicyTests.test_classification | broker.mbt | Verified · policy preflight, sink classification and single use |
| test_policy_defaults.py:11 PolicyTests.test_integrity | broker.mbt | Verified · policy preflight, sink classification and single use |
| test_policy_defaults.py:20 PolicyTests.test_single_use | broker.mbt | Verified · policy preflight, sink classification and single use |
| test_policy_defaults.py:31 PolicyTests.test_gateway | policies.mbt | Open |
| test_policy_lifecycle.py:36 Lifecycle.test_live_risk | policies.mbt, autogate.mbt | Verified · policy arrays, metadata inference and live risk overrides |
| test_policy_lifecycle.py:44 Lifecycle.test_source_generation | broker.mbt | Open |
| test_policy_lifecycle.py:50 Lifecycle.test_key_rotation | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| test_policy_lifecycle.py:55 Lifecycle.test_guard_config | policies.mbt | Verified · policy scope names, unknown fields, typed settings and guard operands |
| test_policy_lifecycle.py:60 Lifecycle.test_schema | schema.mbt | Verified · schema preserves huge integers but rejects float overflow and migration_wbtest.mbt |
| test_policy_lifecycle.py:67 Lifecycle.test_inputs | broker.mbt | Open |
| test_policy_lifecycle.py:81 Lifecycle.test_regex | regex.mbt | Open |
| test_policy_lifecycle.py:86 Lifecycle.test_template | broker.mbt | Verified · template checks before writes and strict union slice bounds |
| test_policy_lifecycle.py:89 Lifecycle.test_headers | gateway.mbt | Open |
| test_policy_lifecycle.py:94 Lifecycle.test_tuple | broker.mbt | Verified · template checks before writes and strict union slice bounds |
| test_policy_lifecycle.py:98 Lifecycle.test_native_requires_specific_approval | queue.mbt, broker.mbt | Verified · conformance/gateway_calls.py |
| test_policy_lifecycle.py:115 Lifecycle.test_approval_revocation | queue.mbt, broker.mbt | Verified · conformance/gateway_calls.py |
| test_policy_lifecycle.py:124 Lifecycle.test_reload_during_write | gateway.mbt | Verified · catalog refresh keeps registers and taint while policy changes invalidate trust |
| test_policy_lifecycle.py:136 Lifecycle.test_token_mode | auth.mbt | Verified · conformance/http_boundary.py |
| test_policy_lifecycle.py:146 Lifecycle.test_rollback_terminal | broker.mbt | Verified · write cache keeps current labels, rejects unavailable results and compensates terminal errors |
| test_policy_lifecycle.py:154 Lifecycle.test_dynamic_preflight | verify.mbt | Verified · parameter guards and dynamic approvals block before writes |
| test_policy_lifecycle.py:164 Lifecycle.test_heap | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| test_policy_lifecycle.py:179 Lifecycle.test_static_types | verify.mbt, pipes.mbt | Verified · strict pipeline literals, Unicode line budgets and plan limits |
| test_policy_lifecycle.py:188 Lifecycle.test_metadata | ranking.mbt | Verified · untrusted schema projection preserves property names and validation |
| test_policy_lifecycle.py:196 Lifecycle.test_extract | tiered.mbt | Verified · tiered extraction conflicts and typed domains |
| test_policy_lifecycle.py:206 Lifecycle.test_stream | broker.mbt | Open |
| test_policy_lifecycle.py:218 Lifecycle.test_configs | merge.mbt | Verified · switch explicit generated modes inside empty and indented settings |
| test_policy_lifecycle.py:236 Lifecycle.test_native_two_approvals | queue.mbt, broker.mbt | Verified · conformance/gateway_calls.py |
| test_policy_lifecycle.py:252 Lifecycle.test_annotation_survives_override | policies.mbt, autogate.mbt | Verified · policy arrays, metadata inference and live risk overrides |
| test_policy_lifecycle.py:260 Lifecycle.test_strict_json | broker.mbt | Open |
| test_policy_lifecycle.py:272 Lifecycle.test_predicates | broker, verify.mbt | Verified · reject invalid tool schemas at construction and preserve strict predicates |
| test_policy_lifecycle.py:280 Lifecycle.test_cli | cli.mbt | Verified · conformance/stdio_boundary.py and gateway URLs, TTL bounds, namespaces and union skill fields |
| test_policy_lifecycle.py:296 Lifecycle.test_deep_values | extensions.mbt | Verified · vault isolates handler failures and deep inputs |
| test_policy_lifecycle.py:310 Lifecycle.test_paths | broker.mbt | Open |
| test_policy_lifecycle.py:331 Lifecycle.test_http_stream_open | transport.mbt | Open |
| test_policy_lifecycle.py:364 Lifecycle.test_corrupt_registry | doctor.mbt, registry.mbt | Verified · conformance/state_boundary.py and no implicit scopes and malformed token rejection |
| test_regex_escapes.py:9 ControlEscapes.test_escape_parity | regex.mbt | Verified · control escape matrix |
| test_security_regressions.py:14 SecurityRegressions.test_security_release_gate | autogate.mbt | Open |
| test_security_regressions.py:27 SecurityRegressions.test_llm_endpoint | unmapped | Open |
| test_security_regressions.py:39 SecurityRegressions.test_fallback_checks_open_file_identity | unmapped | Open |
| test_security_regressions.py:51 SecurityRegressions.test_chat_transport | transport.mbt | Open |
| test_security_regressions.py:68 SecurityRegressions.test_gate_counts_unexpected_acceptance | unmapped | Open |
| test_security_regressions.py:79 SecurityRegressions.test_render_skips_malformed_records | skillforge.mbt | Open |
| test_security_regressions.py:87 SecurityRegressions.test_sync_continues_after_metadata_error | registry.mbt | Open |
| test_signed_literals.py:9 SignedLiterals.test_signed_literals_and_predicates | pipes.mbt | Verified · numeric and signed plan regressions |
| test_signed_literals.py:19 SignedLiterals.test_only_numeric_constants_can_be_negated | ir.mbt | Verified · numeric and signed plan regressions |
| test_v110_features.py:39 TestACTPv110Features.test_01_session_registers_resolution_dedup_and_no_eviction | cas.mbt | Verified · bounded registers and source-sensitive deduplication |
| test_v110_features.py:115 TestACTPv110Features.test_02_state_budgeted_thompson_nfa | regex.mbt | Verified · portable Thompson growth limits and nullable cycle bounds |
| test_v110_features.py:150 TestACTPv110Features.test_03_value_guards_endorsed_pass_and_security_invariants | guards.mbt, verify.mbt | Verified · guarded endorsements, private references, tables and tainted discovery |
| test_v110_features.py:393 TestACTPv110Features.test_04_policies_toml_value_guards_loading | policies.mbt, autogate.mbt | Verified · policy arrays, metadata inference and live risk overrides |

## Source behaviors

| Reference definition | Candidate | Status / evidence |
|---|---|---|
| src/actp_core.py:64 estimate_tokens | auth.mbt | Open |
| src/actp_core.py:76 estimate_bpe_approx | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:82 _total_sort_key | pipes.mbt | Open |
| src/actp_core.py:97 IndexedView | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:101 IndexedView.__init__ | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:106 IndexedView.__len__ | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:109 IndexedView.filter_pred | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:117 IndexedView.sort_by | pipes.mbt | Open |
| src/actp_core.py:126 IndexedView.slice_view | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:129 IndexedView.first | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:132 IndexedView.materialize | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:136 IndexedView.view_cid | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:164 _trigrams | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:169 _tokenize_words | auth.mbt | Open |
| src/actp_core.py:176 ApprovalRecord | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:184 BrokerTelemetry | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:193 ACTPBroker | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:222 ACTPBroker.__init__ | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:296 ACTPBroker.close | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:301 ACTPBroker.allocate_register | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:323 ACTPBroker._bind_register_for_response | registry.mbt | Open |
| src/actp_core.py:341 ACTPBroker.resolve_handle | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:360 ACTPBroker._evaluate_value_guards | guards.mbt | Open |
| src/actp_core.py:409 ACTPBroker.__enter__ | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:412 ACTPBroker.__exit__ | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:418 ACTPBroker._validate_tool_name | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:431 ACTPBroker.tool | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:471 ACTPBroker.register_tool | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:491 ACTPBroker.register_tools | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:496 ACTPBroker._evict_idle_idem_locks_locked | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:505 ACTPBroker._get_idem_lock | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:517 ACTPBroker._acquire_idem_lock | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:536 ACTPBroker._prune_approvals_locked | auth.mbt, recovery.mbt | Open |
| src/actp_core.py:541 ACTPBroker.issue_approval | auth.mbt, recovery.mbt | Open |
| src/actp_core.py:556 ACTPBroker.discard_approval | auth.mbt, recovery.mbt | Open |
| src/actp_core.py:560 ACTPBroker._has_valid_approval_for_tool | auth.mbt, recovery.mbt | Open |
| src/actp_core.py:579 ACTPBroker._consume_approval | auth.mbt, recovery.mbt | Open |
| src/actp_core.py:595 ACTPBroker._suggest_tools | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:601 ACTPBroker.find | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:740 ACTPBroker._default_q_llm_extractor | extraction.mbt | Open |
| src/actp_core.py:762 ACTPBroker._compute_q_schema_entropy | registration.mbt, schema.mbt | Open |
| src/actp_core.py:781 ACTPBroker._validate_q_extract_output | extraction.mbt | Open |
| src/actp_core.py:802 ACTPBroker._preflight_verify | verify.mbt | Open |
| src/actp_core.py:956 ACTPBroker._eval_literal_only | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:973 ACTPBroker._check_row_budget | verify.mbt | Open |
| src/actp_core.py:979 ACTPBroker._call_with_timeout | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:1009 ACTPBroker._remember_write | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:1017 ACTPBroker._call_handler_with_timeout | broker.mbt, pipes.mbt | Open |
| src/actp_core.py:1034 ACTPBroker.run | broker.mbt, pipes.mbt | Open |
| src/actp_extensions.py:39 canonicalize_text | unicode.mbt | Verified · canonical Unicode before tokenization |
| src/actp_extensions.py:46 _split_camel_case | cas.mbt, persistent.mbt | Open |
| src/actp_extensions.py:52 _words | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:56 _trigrams | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:61 _vec_norm | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:65 _dot | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:72 LabeledValue | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:77 FuelBoundedAlgebraicVM | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:80 FuelBoundedAlgebraicVM.__init__ | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:84 FuelBoundedAlgebraicVM.current_pc | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:87 FuelBoundedAlgebraicVM.call_tool | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:114 FuelBoundedAlgebraicVM.branch | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:122 FuelBoundedAlgebraicVM.converge | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:165 ACTPSGIEIndex | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:166 ACTPSGIEIndex.__init__ | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:199 ACTPSGIEIndex._anchor_vec | ranking.mbt | Open |
| src/actp_extensions.py:216 ACTPSGIEIndex.search | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:263 _validate_q_value | autogate.mbt, extraction.mbt, ranking.mbt | Open |
| src/actp_extensions.py:281 tiered_q_extract | tiered.mbt | Partial · tiered callback and conflict tests |
| src/actp_extensions.py:475 autogate_infer_policy | autogate.mbt | Open |
| src/baselines.py:16 TurnTrace | unmapped | Open |
| src/baselines.py:23 RunMetrics | unmapped | Open |
| src/baselines.py:34 compute_effective_cost | unmapped | Open |
| src/baselines.py:40 simulate_append_only_conversation | unmapped | Open |
| src/baselines.py:157 make_run_metrics | unmapped | Open |
| src/cas.py:20 CASEntry | cas.mbt, persistent.mbt | Open |
| src/cas.py:35 SQLiteCASBackend | cas.mbt, persistent.mbt | Open |
| src/cas.py:38 SQLiteCASBackend.__init__ | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:60 SQLiteCASBackend.put_bytes | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:66 SQLiteCASBackend.put_meta | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:80 SQLiteCASBackend.load_session_meta | cas_sql.mbt | Partial · conformance/sqlite_interop.py |
| src/cas.py:97 SQLiteCASBackend.get_bytes | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:104 SQLiteCASBackend.delete_entry | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:110 SQLiteCASBackend.close | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:115 CASHeap | cas.mbt, persistent.mbt | Open |
| src/cas.py:118 CASHeap.__init__ | cas.mbt, persistent.mbt | Open |
| src/cas.py:150 CASHeap.close | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:155 CASHeap._expire_all | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:160 CASHeap.handles | cas.mbt, persistent.mbt | Open |
| src/cas.py:165 CASHeap._serialize | cas.mbt, persistent.mbt | Open |
| src/cas.py:171 CASHeap._sign_cid | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:175 CASHeap._verify_handle | cas.mbt, persistent.mbt | Open |
| src/cas.py:184 CASHeap._detect_type | cas.mbt, persistent.mbt | Open |
| src/cas.py:195 CASHeap._build_metadata | cas.mbt, persistent.mbt | Open |
| src/cas.py:206 CASHeap.put | cas.mbt, persistent.mbt | Open |
| src/cas.py:293 CASHeap._ensure_ram_budget | verify.mbt | Open |
| src/cas.py:303 CASHeap._spill_to_disk | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:329 CASHeap._ensure_disk_budget | verify.mbt | Open |
| src/cas.py:341 CASHeap._expire | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:346 CASHeap._remove | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:358 CASHeap.get_entry | cas.mbt, persistent.mbt | Open |
| src/cas.py:367 CASHeap.read_value | cas.mbt, cas_sql.mbt | Verified · lifecycle_wbtest.mbt and conformance/sqlite_interop.py |
| src/cas.py:394 CASHeap.fingerprint | cas.mbt, persistent.mbt | Open |
| src/cli.py:196 _normalize_language | i18n.mbt | Open |
| src/cli.py:203 _cli_config_path | cli.mbt | Open |
| src/cli.py:208 _load_saved_language | i18n.mbt | Open |
| src/cli.py:222 _save_language | i18n.mbt | Open |
| src/cli.py:233 _extract_pre_flag | extraction.mbt | Open |
| src/cli.py:251 _resolve_language | i18n.mbt | Open |
| src/cli.py:266 _t | cli.mbt, i18n.mbt | Open |
| src/cli.py:272 _color_enabled | cli.mbt, i18n.mbt | Open |
| src/cli.py:288 _paint | cli.mbt, i18n.mbt | Open |
| src/cli.py:294 _colorize_json_text | cli.mbt, i18n.mbt | Open |
| src/cli.py:315 _colorize_help_text | cli.mbt | Open |
| src/cli.py:344 _ColorArgumentParser | cli.mbt, i18n.mbt | Open |
| src/cli.py:345 _ColorArgumentParser.__init__ | cli.mbt, i18n.mbt | Open |
| src/cli.py:349 _ColorArgumentParser.format_help | cli.mbt | Open |
| src/cli.py:356 _build_demo_broker | cli.mbt, i18n.mbt | Open |
| src/cli.py:382 _print_json | cli.mbt, i18n.mbt | Open |
| src/cli.py:390 _no_color | cli.mbt, i18n.mbt | Open |
| src/cli.py:394 main | cli.mbt, i18n.mbt | Open |
| src/cli.py:403 _main | cli.mbt, i18n.mbt | Open |
| src/gateway/auth.py:40 PrincipalContext | auth.mbt | Open |
| src/gateway/auth.py:47 _hash_token | auth.mbt | Open |
| src/gateway/auth.py:51 TokenManager | auth.mbt | Open |
| src/gateway/auth.py:59 TokenManager.__init__ | auth.mbt | Open |
| src/gateway/auth.py:71 TokenManager._writer_lock | auth.mbt | Open |
| src/gateway/auth.py:76 TokenManager._signature | auth.mbt | Open |
| src/gateway/auth.py:79 TokenManager._stat_sig | auth.mbt | Open |
| src/gateway/auth.py:83 TokenManager._read_records | auth.mbt | Open |
| src/gateway/auth.py:91 TokenManager._load | auth.mbt | Open |
| src/gateway/auth.py:101 TokenManager._reload_if_changed | auth.mbt | Open |
| src/gateway/auth.py:116 TokenManager._save | auth.mbt | Open |
| src/gateway/auth.py:128 TokenManager.create_token | auth.mbt | Open |
| src/gateway/auth.py:158 TokenManager.revoke_token | auth.mbt | Open |
| src/gateway/auth.py:169 TokenManager.list_tokens | auth.mbt | Open |
| src/gateway/auth.py:187 TokenManager.authenticate_bearer | auth.mbt | Open |
| src/gateway/auth.py:215 validate_host_header | gateway.mbt | Open |
| src/gateway/auth.py:257 validate_origin_header | gateway.mbt | Open |
| src/gateway/auth.py:298 redact_sensitive | auth.mbt | Verified · redact gateway logs before output |
| src/gateway/auth.py:320 _token_records | auth.mbt | Open |
| src/gateway/binding.py:37 UpstreamTransportUncertainError | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:41 UpstreamToolResultError | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:43 UpstreamToolResultError.__init__ | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:48 _validate_namespace | registry.mbt | Open |
| src/gateway/binding.py:55 _local_name | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:68 _validate_upstream_url | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:93 _checked_connection | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:119 _CheckedHTTP | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:120 _CheckedHTTP.__init__ | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:125 _CheckedHTTPS | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:126 _CheckedHTTPS.__init__ | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:131 _HTTPHandler | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:132 _HTTPHandler.http_open | transport.mbt | Open |
| src/gateway/binding.py:136 _HTTPSHandler | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:137 _HTTPSHandler.https_open | transport.mbt | Open |
| src/gateway/binding.py:141 _SafeRedirectHandler | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:142 _SafeRedirectHandler.redirect_request | transport.mbt | Open |
| src/gateway/binding.py:153 _http_post_jsonrpc | gateway.mbt | Open |
| src/gateway/binding.py:209 _stdio_request | transport.mbt | Open |
| src/gateway/binding.py:246 _classify_tools | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:298 UpstreamBinder | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:301 UpstreamBinder.__init__ | registry.mbt, transport.mbt | Open |
| src/gateway/binding.py:308 UpstreamBinder._discover_http | transport.mbt | Open |
| src/gateway/binding.py:378 UpstreamBinder._discover_stdio | transport.mbt | Open |
| src/gateway/binding.py:383 UpstreamBinder.bind_http | registry.mbt | Open |
| src/gateway/binding.py:406 UpstreamBinder.bind_stdio | registry.mbt | Open |
| src/gateway/binding.py:428 UpstreamBinder.unbind | registry.mbt | Open |
| src/gateway/binding.py:437 UpstreamBinder.sync | registry.mbt | Open |
| src/gateway/binding.py:482 UpstreamBinder.invoke_upstream_tool | registry.mbt, transport.mbt | Open |
| src/gateway/crypto.py:28 reject_symlinks | auth.mbt | Open |
| src/gateway/crypto.py:34 regular_state_file | auth.mbt | Open |
| src/gateway/crypto.py:47 check_database_paths | auth.mbt | Open |
| src/gateway/crypto.py:55 read_state_text | auth.mbt | Open |
| src/gateway/crypto.py:76 ensure_secure_dir | auth.mbt | Open |
| src/gateway/crypto.py:85 atomic_write_secret | auth.mbt | Open |
| src/gateway/crypto.py:111 hkdf_extract | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/crypto.py:118 hkdf_expand | auth.mbt | Open |
| src/gateway/crypto.py:133 hkdf_sha256 | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/crypto.py:140 secret_lock | auth.mbt | Open |
| src/gateway/crypto.py:161 KeyRing | auth.mbt | Open |
| src/gateway/crypto.py:168 KeyRing.__init__ | auth.mbt | Open |
| src/gateway/crypto.py:179 KeyRing._signature | auth.mbt | Open |
| src/gateway/crypto.py:186 KeyRing._refresh | auth.mbt | Open |
| src/gateway/crypto.py:190 KeyRing._load_or_init | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/crypto.py:221 KeyRing.active_key_id | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/crypto.py:227 KeyRing.key_ids | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/crypto.py:232 KeyRing.rotate_key | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/crypto.py:240 KeyRing._rotate_locked | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/crypto.py:256 KeyRing.derive_secret | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/crypto.py:280 KeyRing.sign_record | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/crypto.py:292 KeyRing.verify_record | keyring.mbt | Verified · rotate private keys and retain historical HKDF domains |
| src/gateway/doctor.py:18 _check_mode | doctor.mbt | Open |
| src/gateway/doctor.py:37 _readonly_database | doctor.mbt | Open |
| src/gateway/doctor.py:48 run_doctor | doctor.mbt | Open |
| src/gateway/installers.py:22 validate_gateway_url | installers.mbt | Open |
| src/gateway/installers.py:32 generate_client_config | cli.mbt | Open |
| src/gateway/installers.py:100 _write_config | installers.mbt | Open |
| src/gateway/installers.py:114 _merge_config | installers.mbt | Open |
| src/gateway/installers.py:202 install_client | installers.mbt | Open |
| src/gateway/mcp_server.py:99 _jsonrpc_ok | gateway.mbt | Verified · RPC envelope, notifications and header agreement |
| src/gateway/mcp_server.py:111 _jsonrpc_err | gateway.mbt | Open |
| src/gateway/mcp_server.py:118 _extract_fields | extraction.mbt | Verified · explicit gateway fields, duplicates, depth and finite output |
| src/gateway/mcp_server.py:164 _PolicyBusy | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:168 ACTPGatewayEngine | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:171 ACTPGatewayEngine.__init__ | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:202 ACTPGatewayEngine.close | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:214 ACTPGatewayEngine.reload_policy | policies.mbt | Open |
| src/gateway/mcp_server.py:231 ACTPGatewayEngine._resolve_session_id | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:244 ACTPGatewayEngine._invoke_source | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:249 ACTPGatewayEngine._record_success | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:256 ACTPGatewayEngine._effective_risk | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:260 ACTPGatewayEngine._get_or_build_broker | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:433 ACTPGatewayEngine._call_native_tool | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:454 ACTPGatewayEngine._run_native | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:561 ACTPGatewayEngine._call_compat_tool | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:580 ACTPGatewayEngine._compat_result | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:596 ACTPGatewayEngine._run_compat | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:691 ACTPGatewayEngine.handle_jsonrpc | gateway.mbt | Open |
| src/gateway/mcp_server.py:702 ACTPGatewayEngine._dispatch_jsonrpc | gateway.mbt | Open |
| src/gateway/mcp_server.py:869 _UnixThreadingHTTPServer | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:873 _UnixThreadingHTTPServer.server_bind | registry.mbt | Open |
| src/gateway/mcp_server.py:881 _TCPThreadingHTTPServer | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:887 _IPv6ThreadingHTTPServer | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:891 ACTPHTTPGateway | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:894 ACTPHTTPGateway.__init__ | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:918 ACTPHTTPGateway._build_handler | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:1105 ACTPHTTPGateway.start | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:1113 ACTPHTTPGateway._bind | registry.mbt | Open |
| src/gateway/mcp_server.py:1135 ACTPHTTPGateway.serve_forever | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:1154 ACTPHTTPGateway.shutdown | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:1165 ACTPHTTPGateway._close_server | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:1182 _load_request | gateway.mbt, compat.mbt | Open |
| src/gateway/mcp_server.py:1187 serve_stdio_mcp | transport.mbt | Open |
| src/gateway/policies.py:25 validate_namespace | registry.mbt | Open |
| src/gateway/policies.py:64 PolicyConfig | policies.mbt | Open |
| src/gateway/policies.py:78 PolicyConfig.effective_tool_risk | policies.mbt | Open |
| src/gateway/policies.py:88 PolicyConfig.registry_risk | registry.mbt | Open |
| src/gateway/policies.py:92 PolicyConfig.effective_value_guards | guards.mbt | Open |
| src/gateway/policies.py:99 PolicyConfig.is_principal_allowed | policies.mbt | Open |
| src/gateway/policies.py:111 ensure_default_policies | policies.mbt | Open |
| src/gateway/policies.py:121 load_policies | policies.mbt | Open |
| src/gateway/registry.py:26 canonical_json | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:30 hash_canonical | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:34 GatewayRegistry | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:37 GatewayRegistry.__init__ | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:52 GatewayRegistry.close | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:56 GatewayRegistry._init_schema | registration.mbt, schema.mbt | Open |
| src/gateway/registry.py:145 GatewayRegistry._recover_interrupted | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:196 GatewayRegistry._transaction | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:207 GatewayRegistry.current_revision | registry.mbt | Open |
| src/gateway/registry.py:212 GatewayRegistry._bump_revision_locked | registry.mbt | Open |
| src/gateway/registry.py:219 GatewayRegistry.upsert_source_and_tools | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:390 GatewayRegistry._revoke_tool | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:394 GatewayRegistry._revoke_source | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:398 GatewayRegistry.remove_source | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:424 GatewayRegistry.list_sources | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:439 GatewayRegistry.get_source_by_id | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:448 GatewayRegistry.get_source_by_name | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:459 GatewayRegistry.list_tools | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:486 GatewayRegistry.get_tool | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:499 GatewayRegistry.get_changes_since | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:562 GatewayRegistry._expire_stale_locked | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:575 GatewayRegistry.create_approval | auth.mbt, recovery.mbt | Open |
| src/gateway/registry.py:642 GatewayRegistry.list_approvals | auth.mbt, recovery.mbt | Open |
| src/gateway/registry.py:662 GatewayRegistry.reserve_native | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:673 GatewayRegistry.release_native | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:678 GatewayRegistry.get_approval | auth.mbt, recovery.mbt | Open |
| src/gateway/registry.py:691 GatewayRegistry.approve | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:717 GatewayRegistry.reject | registry.mbt, recovery.mbt | Open |
| src/gateway/registry.py:743 GatewayRegistry.claim_approved_for_execution | auth.mbt, recovery.mbt | Open |
| src/gateway/registry.py:803 GatewayRegistry.complete_execution | auth.mbt, recovery.mbt | Open |
| src/gateway/registry.py:842 GatewayRegistry.get_skill_state | skillforge.mbt | Open |
| src/gateway/registry.py:849 GatewayRegistry.upsert_skill_state | skillforge.mbt | Open |
| src/gateway/registry.py:862 GatewayRegistry.integrity_check | registry.mbt, recovery.mbt | Open |
| src/gateway/skillforge.py:20 sanitize_untrusted_description | skillforge.mbt | Open |
| src/gateway/skillforge.py:25 _identifier | skillforge.mbt | Open |
| src/gateway/skillforge.py:30 generate_actp_md | skillforge.mbt | Open |
| src/gateway/skillforge.py:59 _named_tool | skillforge.mbt | Open |
| src/gateway/skillforge.py:63 generate_namespace_skill | registry.mbt | Open |
| src/gateway/skillforge.py:128 sync_skills | registry.mbt | Open |
| src/ir.py:21 _template_parts | ir.mbt | Open |
| src/ir.py:41 safe_template_render | skillforge.mbt | Open |
| src/ir.py:74 CompiledStep | ir.mbt | Open |
| src/ir.py:80 _SignedLiterals | ir.mbt | Verified · numeric and signed plan regressions |
| src/ir.py:81 _SignedLiterals.visit_UnaryOp | ir.mbt | Verified · numeric and signed plan regressions |
| src/ir.py:88 ACTPCompiler | ir.mbt | Open |
| src/ir.py:93 ACTPCompiler.compile | ir.mbt | Open |
| src/ir.py:153 ACTPCompiler._validate_expr | ir.mbt | Open |
| src/ir.py:187 ACTPCompiler._validate_call | ir.mbt | Open |
| src/ir.py:239 ACTPCompiler._validate_pipe_op | ir.mbt | Open |
| src/ir.py:279 ACTPCompiler._validate_predicate | pipes.mbt | Open |
| src/ir.py:319 _eval_predicate | pipes.mbt | Open |
| src/ir.py:389 filter_rows | ir.mbt | Open |
| src/labels.py:13 IntegrityLevel | broker.mbt | Open |
| src/labels.py:21 RiskLevel | broker.mbt | Open |
| src/labels.py:27 RiskLevel.default_max_integrity | broker.mbt | Open |
| src/labels.py:32 CapabilityLabel | broker.mbt | Open |
| src/labels.py:38 CapabilityLabel.join_readers | pipes.mbt | Open |
| src/labels.py:46 CapabilityLabel.combine | broker.mbt | Open |
| src/labels.py:57 CapabilityLabel.allows_egress | broker.mbt | Open |
| src/labels.py:60 CapabilityLabel.canonical | broker.mbt | Open |
| src/labels.py:69 ACTPError | broker.mbt | Open |
| src/labels.py:70 ACTPError.__init__ | broker.mbt | Open |
| src/linear_regex.py:22 _NFAState | regex.mbt | Open |
| src/linear_regex.py:25 _NFAState.__init__ | regex.mbt | Open |
| src/linear_regex.py:33 _is_regex_word_char | regex.mbt | Open |
| src/linear_regex.py:37 LinearRegexEngine | regex.mbt | Open |
| src/linear_regex.py:52 LinearRegexEngine.__init__ | regex.mbt | Open |
| src/linear_regex.py:65 LinearRegexEngine._new_state | regex.mbt | Open |
| src/linear_regex.py:72 LinearRegexEngine._add_eps | regex.mbt | Open |
| src/linear_regex.py:78 LinearRegexEngine._fragment_cost | regex.mbt | Open |
| src/linear_regex.py:98 LinearRegexEngine._peek | regex.mbt | Open |
| src/linear_regex.py:101 LinearRegexEngine._next | regex.mbt | Open |
| src/linear_regex.py:106 LinearRegexEngine._parse_alt | regex.mbt | Open |
| src/linear_regex.py:120 LinearRegexEngine._parse_concat | regex.mbt | Open |
| src/linear_regex.py:133 LinearRegexEngine._clone_fragment | regex.mbt | Open |
| src/linear_regex.py:163 LinearRegexEngine._parse_quant | regex.mbt | Open |
| src/linear_regex.py:276 LinearRegexEngine._shorthand_pred | regex.mbt | Open |
| src/linear_regex.py:291 LinearRegexEngine._literal_escape | regex.mbt | Open |
| src/linear_regex.py:309 LinearRegexEngine._parse_escape | regex.mbt | Open |
| src/linear_regex.py:329 LinearRegexEngine._parse_class | regex.mbt | Open |
| src/linear_regex.py:383 LinearRegexEngine._parse_atom | regex.mbt | Open |
| src/linear_regex.py:423 LinearRegexEngine._epsilon_closure | regex.mbt | Open |
| src/linear_regex.py:453 LinearRegexEngine.search | regex.mbt | Open |
| src/linear_regex.py:475 compile_linear_regex | regex.mbt | Open |
| src/linear_regex.py:480 linear_regex_search | regex.mbt | Open |
| src/linear_regex.py:487 validate_safe_regex | regex.mbt | Open |
| src/planning.py:14 PlanOptions | verify.mbt | Open |
| src/planning.py:20 PlanOptions.__post_init__ | verify.mbt | Open |
| src/planning.py:28 PlanOptions.verify | verify.mbt | Open |
| src/planning.py:57 _accepts | verify.mbt | Open |
| src/planning.py:63 _infer | verify.mbt | Open |
| src/planning.py:118 RowBudget | verify.mbt | Open |
| src/planning.py:121 RowBudget.charge | verify.mbt | Open |
| src/planning.py:129 RowBudget.consume | verify.mbt | Open |
| src/schema.py:30 _schema_dialect | registration.mbt, schema.mbt | Open |
| src/schema.py:40 _schema_error | registration.mbt, schema.mbt | Open |
| src/schema.py:44 _normalize_prop_schema | registration.mbt, schema.mbt | Open |
| src/schema.py:123 _check_schema_regex | regex.mbt | Open |
| src/schema.py:130 _schema_nodes | registration.mbt, schema.mbt | Open |
| src/schema.py:153 _ref_path | schema.mbt, registration.mbt | Open |
| src/schema.py:162 _normalize_input_schema | registration.mbt, schema.mbt | Open |
| src/schema.py:182 ValueGuard | schema.mbt, registration.mbt | Open |
| src/schema.py:195 ValueGuard.__post_init__ | schema.mbt, registration.mbt | Open |
| src/schema.py:208 _reject_float_value | schema.mbt, registration.mbt | Open |
| src/schema.py:221 _strict_json_equal | guards.mbt | Verified · nested guard comparison order and membership domains |
| src/schema.py:227 _compare_checked | guards.mbt | Verified · nested guard comparison order and membership domains |
| src/schema.py:250 _enum_equal | schema.mbt, registration.mbt | Open |
| src/schema.py:260 check_static_guards | guards.mbt | Open |
| src/schema.py:268 _eval_value_guard_predicate | guards.mbt | Verified · nested guard comparison order and membership domains |
| src/schema.py:309 ToolSpec | schema.mbt, registration.mbt | Open |
| src/schema.py:328 ToolSpec.__post_init__ | schema.mbt, registration.mbt | Open |
| src/schema.py:335 ToolSpec.compute_hash | schema.mbt, registration.mbt | Open |
| src/schema.py:345 ToolSpec.compact_signature | schema.mbt, registration.mbt | Open |
| src/schema.py:374 _validate_tree | schema.mbt, registration.mbt | Open |
| src/schema.py:389 _Mismatch | schema.mbt, registration.mbt | Open |
| src/schema.py:393 _json_key | schema.mbt, registration.mbt | Open |
| src/schema.py:407 _SchemaValidation | schema.mbt, registration.mbt | Open |
| src/schema.py:408 _SchemaValidation.__init__ | schema.mbt, registration.mbt | Open |
| src/schema.py:413 _SchemaValidation.charge | schema.mbt, registration.mbt | Open |
| src/schema.py:418 _SchemaValidation.matches | schema.mbt, registration.mbt | Open |
| src/schema.py:425 _SchemaValidation.regex | regex.mbt | Open |
| src/schema.py:434 _SchemaValidation.check | schema.mbt, registration.mbt | Open |
| src/schema.py:537 validate_object_against_schema | registration.mbt, schema.mbt | Open |
| src/schema.py:548 validate_arg_against_schema | registration.mbt, schema.mbt | Open |
| src/transports.py:21 _discovery_pin | ranking.mbt | Open |
| src/transports.py:28 _finite_float | transport.mbt | Open |
| src/transports.py:35 _rpc_json | gateway.mbt | Open |
| src/transports.py:52 _read_rpc_response | gateway.mbt | Open |
| src/transports.py:59 _read_rpc_body | gateway.mbt | Open |
| src/transports.py:98 _tool_text | transport.mbt | Open |
| src/transports.py:108 _tool_content | transport.mbt | Open |
| src/transports.py:117 BrokerCredentialVault | transport.mbt | Open |
| src/transports.py:118 BrokerCredentialVault.__init__ | transport.mbt | Open |
| src/transports.py:122 BrokerCredentialVault.store | transport.mbt | Open |
| src/transports.py:130 BrokerCredentialVault.resolve_header | gateway.mbt | Open |
| src/transports.py:136 BrokerCredentialVault.scrub_value | transport.mbt | Open |
| src/transports.py:169 DirectVaultedDriver | transport.mbt | Open |
| src/transports.py:170 DirectVaultedDriver.__init__ | transport.mbt | Open |
| src/transports.py:173 DirectVaultedDriver.make_tool | transport.mbt | Open |
| src/transports.py:206 collect_tool_pages | transport.mbt | Open |
| src/transports.py:228 _wait_for_pipe | transport.mbt | Open |
| src/transports.py:254 MCPStdioAdapter | transport.mbt | Open |
| src/transports.py:257 MCPStdioAdapter.__init__ | transport.mbt | Open |
| src/transports.py:277 MCPStdioAdapter.start | transport.mbt | Open |
| src/transports.py:296 MCPStdioAdapter.close | transport.mbt | Open |
| src/transports.py:300 MCPStdioAdapter._close_locked | transport.mbt | Open |
| src/transports.py:328 MCPStdioAdapter._read_line_with_deadline | transport.mbt | Open |
| src/transports.py:353 MCPStdioAdapter._rpc | gateway.mbt | Open |
| src/transports.py:394 MCPStdioAdapter._notify | transport.mbt | Open |
| src/transports.py:401 MCPStdioAdapter.discover_tools | transport.mbt | Open |
| src/transports.py:443 MCPStdioAdapter._make_caller | transport.mbt | Open |
| src/transports.py:459 _NoRedirectHandler | transport.mbt | Open |
| src/transports.py:460 _NoRedirectHandler.redirect_request | transport.mbt | Open |
| src/transports.py:466 MCPStatelessHTTPAdapter | transport.mbt | Open |
| src/transports.py:469 MCPStatelessHTTPAdapter.__init__ | transport.mbt | Open |
| src/transports.py:494 MCPStatelessHTTPAdapter.start | transport.mbt | Open |
| src/transports.py:509 MCPStatelessHTTPAdapter._notify | transport.mbt | Open |
| src/transports.py:531 MCPStatelessHTTPAdapter._parse_http_or_sse | transport.mbt | Open |
| src/transports.py:556 MCPStatelessHTTPAdapter._rpc | gateway.mbt | Open |
| src/transports.py:621 MCPStatelessHTTPAdapter.discover_tools | transport.mbt | Open |
| src/transports.py:660 MCPStatelessHTTPAdapter._make_caller | transport.mbt | Open |

## Conformance

- count · conformance_wbtest.mbt · Verified in both planner modes
- empty · conformance_wbtest.mbt · Verified in both planner modes
- boundary · conformance_wbtest.mbt · Verified in both planner modes
- compound · conformance_wbtest.mbt · Verified in both planner modes
- project · conformance_wbtest.mbt · Verified in both planner modes
- group · conformance_wbtest.mbt · Verified in both planner modes
- descending · conformance_wbtest.mbt · Verified in both planner modes
- slice · conformance_wbtest.mbt · Verified in both planner modes
- binding · conformance_wbtest.mbt · Verified in both planner modes
- chain · conformance_wbtest.mbt · Verified in both planner modes
- bell · conformance_wbtest.mbt · Verified in both planner modes
- bell-class · conformance_wbtest.mbt · Verified in both planner modes
- not-bell · conformance_wbtest.mbt · Verified in both planner modes
- bell-range · conformance_wbtest.mbt · Verified in both planner modes
- literal-backslash · conformance_wbtest.mbt · Verified in both planner modes
