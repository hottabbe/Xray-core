// Used by build.rs to disable prost's Debug and by the library to supply a
// replacement. Keep public diagnostic fields in the first list, and fields
// that contain credentials (or opaque serialized settings) in the second.
macro_rules! redacted_messages {
    ($apply:ident) => {
        $apply! {
            ".xray.common.serial.TypedMessage" => xray::common::serial::TypedMessage {
                [r#type], [value]
            }
            ".xray.proxy.http.Account" => xray::proxy::http::Account {
                [username], [password]
            }
            ".xray.proxy.http.ServerConfig" => xray::proxy::http::ServerConfig {
                [allow_transparent, user_level], [accounts]
            }
            ".xray.proxy.http.Header" => xray::proxy::http::Header {
                [key], [], header(value, key)
            }
            ".xray.transport.internet.headers.http.Header" => xray::transport::internet::headers::http::Header {
                [name], [], header(value, name)
            }
            ".xray.proxy.socks.Account" => xray::proxy::socks::Account {
                [username], [password]
            }
            ".xray.proxy.socks.ServerConfig" => xray::proxy::socks::ServerConfig {
                [auth_type, address, udp_enabled, user_level], [accounts]
            }
            ".xray.proxy.shadowsocks.Account" => xray::proxy::shadowsocks::Account {
                [cipher_type, iv_check], [password]
            }
            ".xray.proxy.shadowsocks_2022.Account" => xray::proxy::shadowsocks_2022::Account {
                [], [key]
            }
            ".xray.proxy.shadowsocks_2022.ServerConfig" => xray::proxy::shadowsocks_2022::ServerConfig {
                [method, email, level, network], [key]
            }
            ".xray.proxy.shadowsocks_2022.MultiUserServerConfig" => xray::proxy::shadowsocks_2022::MultiUserServerConfig {
                [method, users, network], [key]
            }
            ".xray.proxy.shadowsocks_2022.RelayServerConfig" => xray::proxy::shadowsocks_2022::RelayServerConfig {
                [method, destinations, network], [key]
            }
            ".xray.proxy.shadowsocks_2022.RelayDestination" => xray::proxy::shadowsocks_2022::RelayDestination {
                [address, port, email, level], [key]
            }
            ".xray.proxy.shadowsocks_2022.ClientConfig" => xray::proxy::shadowsocks_2022::ClientConfig {
                [address, port, method], [key]
            }
            ".xray.proxy.trojan.Account" => xray::proxy::trojan::Account {
                [], [password]
            }
            ".xray.proxy.vmess.Account" => xray::proxy::vmess::Account {
                [security_settings, tests_enabled], [id]
            }
            ".xray.proxy.vless.Account" => xray::proxy::vless::Account {
                [flow, xor_mode, seconds, padding, reverse, testpre, testseed], [id, encryption]
            }
            ".xray.proxy.vless.inbound.Config" => xray::proxy::vless::inbound::Config {
                [users, fallbacks, xor_mode, seconds_from, seconds_to, padding], [decryption]
            }
            ".xray.proxy.hysteria.account.Account" => xray::proxy::hysteria::account::Account {
                [], [auth]
            }
            ".xray.proxy.masque.Account" => xray::proxy::masque::Account {
                [], [password]
            }
            ".xray.proxy.wireguard.PeerConfig" => xray::proxy::wireguard::PeerConfig {
                [public_key, endpoint, keep_alive, allowed_ips], [pre_shared_key]
            }
            ".xray.proxy.wireguard.DeviceConfig" => xray::proxy::wireguard::DeviceConfig {
                [endpoint, peers, users, mtu, reserved, is_client, no_kernel_tun, dns], [secret_key]
            }
            ".xray.transport.internet.tls.Certificate" => xray::transport::internet::tls::Certificate {
                [certificate, certificate_path, key_path, usage, ocsp_stapling, one_time_loading, build_chain], [key]
            }
            ".xray.transport.internet.tls.Config" => xray::transport::internet::tls::Config {
                [certificate, server_name, next_protocol, enable_session_resumption, disable_system_root,
                min_version, max_version, cipher_suites, fingerprint, reject_unknown_sni, master_key_log,
                curve_preferences, verify_peer_cert_by_name, ech_config_list, ech_socket_settings,
                pinned_peer_cert_sha256, use_system_ca], [ech_server_keys]
            }
            ".xray.transport.internet.reality.Config" => xray::transport::internet::reality::Config {
                [show, dest, r#type, xver, server_names, min_client_ver, max_client_ver, max_time_diff,
                limit_fallback_upload, limit_fallback_download, fingerprint, server_name, public_key,
                mldsa65_verify, spider_x, spider_y, master_key_log], [private_key, short_ids, mldsa65_seed, short_id]
            }
            ".xray.transport.internet.chimera.Route12" => xray::transport::internet::chimera::Route12 {
                [version, sni, spki_sha256, direct, offer, bootstrap_port, ticket_max_uses,
                ticket_max_age_seconds, require_same_name], [key]
            }
            ".xray.transport.internet.chimera.Config" => xray::transport::internet::chimera::Config {
                [host, path, max_header_bytes, mode, web_root, index_file, not_found_file, server_header,
                redirect_url, route12, open_timeout_ms, reuse_timeout_ms, tcp_not_sent_lowat,
                breaker_pipeline, traffic_profile, tls13_tunnel], [token], headers(headers)
            }
            ".xray.transport.internet.hysteria.Config" => xray::transport::internet::hysteria::Config {
                [udp_idle_timeout, masq_type, masq_file, masq_url, masq_url_rewrite_host, masq_url_x_forwarded,
                masq_url_insecure, masq_string, masq_string_status_code], [auth], headers(masq_string_headers)
            }
            ".xray.transport.internet.masque.Config" => xray::transport::internet::masque::Config {
                [host, path, warp, xmux], [], headers(headers)
            }
            ".xray.transport.internet.masque.Warp" => xray::transport::internet::masque::Warp {
                [public_key, address], [private_key]
            }
            ".xray.transport.internet.websocket.Config" => xray::transport::internet::websocket::Config {
                [host, path, accept_proxy_protocol, ed, heartbeat_period], [], headers(header)
            }
            ".xray.transport.internet.httpupgrade.Config" => xray::transport::internet::httpupgrade::Config {
                [host, path, accept_proxy_protocol, ed], [], headers(header)
            }
            ".xray.transport.internet.splithttp.Config" => xray::transport::internet::splithttp::Config {
                [host, path, mode, x_padding_bytes, no_grpc_header, no_sse_header, sc_max_each_post_bytes,
                sc_min_posts_interval_ms, sc_max_buffered_posts, sc_stream_up_server_secs, xmux, download_settings,
                x_padding_obfs_mode, x_padding_key, x_padding_header, x_padding_placement, x_padding_method,
                uplink_http_method, session_id_placement, session_id_key, seq_placement, seq_key,
                uplink_data_placement, uplink_data_key, uplink_chunk_size, server_max_header_bytes,
                session_id_table, session_id_length, h2_params], [], headers(headers)
            }
            ".xray.transport.internet.xdrive.Config" => xray::transport::internet::xdrive::Config {
                [remote_folder, service, segment_bytes, flush_interval_ms, poll_interval_ms,
                max_poll_interval_ms, session_ttl_seconds, concurrency, eager_window_ms, hole_timeout_ms, xmux, s3], [secrets, template]
            }
            ".xray.transport.internet.finalmask.realm.Config" => xray::transport::internet::finalmask::realm::Config {
                [scheme, host, port, id, stun_servers, tls_config, ip_mode, port_mapping], [token]
            }
            ".xray.transport.internet.finalmask.turn.Server" => xray::transport::internet::finalmask::turn::Server {
                [server, username], [password]
            }
            ".xray.transport.internet.finalmask.salamander.Config" => xray::transport::internet::finalmask::salamander::Config {
                [], [password]
            }
            ".xray.transport.internet.finalmask.salamander.GeckoConfig" => xray::transport::internet::finalmask::salamander::GeckoConfig {
                [min_packet_size, max_packet_size], [password]
            }
            ".xray.transport.internet.finalmask.sudoku.Config" => xray::transport::internet::finalmask::sudoku::Config {
                [ascii, custom_table, padding_min, padding_max, custom_tables], [password]
            }
            ".xray.transport.internet.finalmask.mkcp.aes128gcm.Config" => xray::transport::internet::finalmask::mkcp::aes128gcm::Config {
                [], [password]
            }
            ".xray.transport.internet.finalmask.xmc.Config" => xray::transport::internet::finalmask::xmc::Config {
                [rsa_public_key, hostname, profiles, paddings, yggdrasil, no_padding, data_channel,
                padding_channel, protocol_version], [password, rsa_private_key]
            }
            ".xray.transport.internet.finalmask.xmc.Yggdrasil" => xray::transport::internet::finalmask::xmc::Yggdrasil {
                [api, username, player, allow], [password]
            }
            ".xray.app.router.WebhookConfig" => xray::app::router::WebhookConfig {
                [url, deduplication], [], headers(headers)
            }
        }
    };
}
