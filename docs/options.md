# icloudpd 1.36.2 option inventory

All rows pending full parity. See [gateway](network.md) and [direct](cloud.md) subsets. Each option requires success and failure tests.
See [contract](contract.md) for effects and errors. Values are parser defaults before configuration resolution.

Test ID | Flags | Constraints and defaults | Local CLI
---|---|---|---
options_directory | -d --directory | string | subset
options_auth_only | --auth-only | action='store_true' | subset
options_adp_web_access | --adp-web-access | action='store_true' | fixture automation subset
options_cookie_directory | --cookie-directory | default='~/.pyicloud' | fixture automation subset
options_size | --size | choices=['original', 'medium', 'thumb', 'adjusted', 'alternative'] default=None action='append' type=lower | subset
options_live_photo_size | --live-photo-size | choices=['original', 'adjusted', 'medium', 'thumb'] default='original' action='store' type=lower | subset
options_recent | --recent | type=non_negative_int default=None | subset
options_until_found | --until-found | type=non_negative_int default=None | subset
options_album | -a --album | action='append' default=[] | subset
options_list_albums | -l --list-albums | action='store_true' | subset
options_library | --library | default='PrimarySync' | subset
options_list_libraries | --list-libraries | action='store_true' | subset
options_skip_videos | --skip-videos | action='store_true' | subset
options_skip_screenshots | --skip-screenshots | action='store_true' | direct subset
options_skip_live_photos | --skip-live-photos | action='store_true' | subset
options_live_photo_directory | --live-photo-directory | default=None | gateway subset
options_screenshot_directory | --screenshot-directory | default=None | gateway subset
options_video_directory | --video-directory | default=None | gateway subset
options_xmp_sidecar | --xmp-sidecar | action='store_true' | gateway subset
options_xmp_sidecar_only | --xmp-sidecar-only | action='store_true' | gateway subset
options_force_size | --force-size | action='store_true' | subset
options_auto_delete | --auto-delete | action='store_true' | fixture retention subset
options_prune_orphans | --prune-orphans | action='store_true' | fixture mirror subset
options_prune_orphans_adopt_existing | --prune-orphans-adopt-existing | action='store_true' | fixture mirror subset
options_folder_structure | --folder-structure | default='{:%Y/%m/%d}' type=validate_folder_structure | gateway subset
options_set_exif_datetime | --set-exif-datetime | action='store_true' | gateway subset
options_smtp_username | --smtp-username | default=None | fixture automation subset
options_smtp_password | --smtp-password | default=None | fixture automation subset
options_smtp_host | --smtp-host | default='smtp.gmail.com' | fixture automation subset
options_smtp_port | --smtp-port | type=port_number default=587 | fixture automation subset
options_smtp_no_tls | --smtp-no-tls | action='store_true' | fixture automation subset
options_notification_email | --notification-email | default=None type=str | fixture automation subset
options_notification_email_from | --notification-email-from | default=None type=str | fixture automation subset
options_notification_script | --notification-script | type=pathlib.Path default=None | fixture automation subset
options_delete_after_download | --delete-after-download | action='store_true' | fixture retention subset
options_keep_icloud_recent_days | --keep-icloud-recent-days | type=non_negative_int default=None | fixture retention subset
options_dry_run | --dry-run | action='store_true' default=False | subset
options_keep_unicode_in_filenames | --keep-unicode-in-filenames | action='store_true' default=False | fixture mirror subset
options_live_photo_mov_filename_policy | --live-photo-mov-filename-policy | choices=['suffix', 'original'] default='suffix' type=lower | gateway subset
options_align_raw | --align-raw | choices=['as-is', 'original', 'alternative'] default='as-is' type=lower | gateway subset
options_file_match_policy | --file-match-policy | choices=['name-size-dedup-with-suffix', 'name-id7'] default='name-size-dedup-with-suffix' type=lower | direct subset
options_skip_created_before | --skip-created-before | default=None type=parse_timestamp_or_timedelta_tz_error | direct subset
options_skip_created_after | --skip-created-after | default=None type=parse_timestamp_or_timedelta_tz_error | direct subset
options_skip_photos | --skip-photos | action='store_true' | subset
options_delete_list | --delete-list | default=None type=pathlib.Path | fixture retention subset
options_delete_list_allow_undated | --delete-list-allow-undated | action='store_true' | fixture retention subset
options_delete_list_max | --delete-list-max | default=50 type=non_negative_int | fixture retention subset
options_exclude_filename | --exclude-filename | action='append' | direct subset
options_temp_suffix | --temp-suffix | type=validate_temp_suffix default='.part' | gateway subset
options_ignore_indexing_state | --ignore-indexing-state | action='store_true' | subset
options_username | -u --username | type=lower | subset
options_password | -p --password | default=None type=str | fixture automation subset
options_help | --help -h | action='store_true' | subset
options_version | --version | action='store_true' | subset
options_use_os_locale | --use-os-locale | action='store_true' | fixture automation subset
options_only_print_filenames | --only-print-filenames | action='store_true' | subset
options_log_level | --log-level | choices=['debug', 'info', 'error'] default='debug' type=lower | fixture automation subset
options_no_progress_bar | --no-progress-bar | action='store_true' | subset
options_threads_num | --threads-num | type=int default=1 | subset
options_domain | --domain | choices=['com', 'cn'] default='com' | fixture automation subset
options_watch_with_interval | --watch-with-interval | type=non_negative_int default=None | gateway subset
options_webui_api | --webui-api | action='store_true' | fixture automation subset
options_password_provider | --password-provider | choices=['console', 'keyring', 'parameter', 'webui'] default=None action='append' type=lower | fixture automation subset
options_mfa_provider | --mfa-provider | choices=['console', 'webui'] default='console' type=lower | fixture automation subset
options_mfa_no_auto_push | --mfa-no-auto-push | default=False action='store_true' | fixture automation subset
options_webui_host | --webui-host | default='0.0.0.0' | fixture automation subset
