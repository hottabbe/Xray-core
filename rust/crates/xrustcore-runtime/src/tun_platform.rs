//! Runtime integration of TUN platform features: system routes,
//! outbound interface binding, system DNS takeover and the Go-compatible DNS
//! routing preflight.

use std::{io, net::IpAddr, sync::Arc};

use xrustcore_apps::log::Level;
use xrustcore_net::{Address, Destination, Network, Port, install_outbound_interface};
use xrustcore_proto::xray::{app::dns as dns_proto, common::net::ip_or_domain};
use xrustcore_router::RouteContext;
use xrustcore_session::{Content, Inbound, Outbound as SessionOutbound};
use xrustcore_tun::{
    InterfaceRef,
    platform::{
        AppliedRoutes, CommandRunner, NetworkControl, SystemCommandRunner, SystemDns,
        select_outbound_interface,
    },
};

use crate::{
    SettingsResult,
    dispatch::{Dispatcher, OutboundHandler},
    log::RuntimeLogger,
    tun::TunInboundConfig,
};

const PROBE_SOURCE_PORT: u16 = 49152;
#[cfg(windows)]
mod windows;

/// Backend injection point for platform tests. Production uses
/// [`SystemPlatformServices`].
trait PlatformServices: Send + Sync {
    fn network(&self, config: &TunInboundConfig) -> io::Result<Arc<dyn NetworkControl>>;
    fn dns_runner(&self) -> Arc<dyn CommandRunner>;
    fn install_outbound(&self, interface: Option<&str>) -> Arc<dyn Binding>;
}

trait Binding: Send + Sync {
    fn update(&self, interface: Option<&str>);
}

impl Binding for xrustcore_net::OutboundInterfaceGuard {
    fn update(&self, interface: Option<&str>) {
        self.update(interface);
    }
}

pub(crate) struct SystemPlatformServices;

impl PlatformServices for SystemPlatformServices {
    fn network(&self, _config: &TunInboundConfig) -> io::Result<Arc<dyn NetworkControl>> {
        #[cfg(windows)]
        return Ok(xrustcore_tun::platform::windows::network_control(
            &_config.auto_system_routing_table,
        ));
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        return xrustcore_tun::platform::bsd_network_control(&_config.addresses, self.dns_runner());
        #[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
        xrustcore_tun::platform::system_network_control()
    }

    fn dns_runner(&self) -> Arc<dyn CommandRunner> {
        Arc::new(SystemCommandRunner)
    }

    fn install_outbound(&self, interface: Option<&str>) -> Arc<dyn Binding> {
        Arc::new(install_outbound_interface(interface))
    }
}

/// Platform resources owned by one TUN inbound. Dropping the value (or
/// calling [`Self::close`]) reverts system DNS, removes installed routes and
/// clears the outbound interface binding in Go's `LinuxTun.Close` order.
#[derive(Default)]
pub(crate) struct TunPlatform {
    #[cfg(windows)]
    resolver: Option<Arc<dyn xrustcore_net::SystemResolver>>,
    dns: Option<SystemDns>,
    routes: Option<AppliedRoutes>,
    outbound: Option<Arc<dyn Binding>>,
    monitor: Option<Box<dyn Send + Sync>>,
    outbound_control: Option<Arc<dyn NetworkControl>>,
}

impl TunPlatform {
    pub(crate) async fn apply(
        tag: &str,
        config: &TunInboundConfig,
        interface: Option<InterfaceRef>,
        dispatcher: &Dispatcher,
        logger: &Arc<RuntimeLogger>,
    ) -> SettingsResult<Self> {
        Self::apply_with(
            tag,
            config,
            interface,
            dispatcher,
            logger,
            &SystemPlatformServices,
        )
        .await
    }

    async fn apply_with(
        tag: &str,
        config: &TunInboundConfig,
        interface: Option<InterfaceRef>,
        dispatcher: &Dispatcher,
        logger: &Arc<RuntimeLogger>,
        services: &dyn PlatformServices,
    ) -> SettingsResult<Self> {
        // Windows programs routes, DNS and WFP during adapter startup.
        // Android leaves routes and DNS to the application's VpnService.
        let host_managed = !cfg!(any(windows, target_os = "android"));
        let wants_routes = host_managed && !config.auto_system_routing_table.is_empty();
        let wants_dns = host_managed && config.auto_system_dns_to_gateway;
        let wants_outbound = !config.auto_outbounds_interface.is_empty();
        #[cfg(windows)]
        let wants_resolver = !config.windows.dns.is_empty();
        #[cfg(not(windows))]
        let wants_resolver = false;
        if !(wants_routes || wants_dns || wants_outbound || wants_resolver) {
            return Ok(Self::default());
        }

        if !cfg!(any(
            windows,
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "freebsd"
        )) {
            return Err(format!(
                "inbound {tag:?}: automatic TUN platform configuration is unavailable on this platform"
            )
            .into());
        }

        {
            let mut platform = Self::default();
            let control = if wants_routes || wants_outbound {
                Some(
                    services
                        .network(config)
                        .map_err(|error| format!("inbound {tag:?}: system routing: {error}"))?,
                )
            } else {
                None
            };

            if wants_outbound {
                if cfg!(any(
                    windows,
                    target_os = "android",
                    target_os = "macos",
                    target_os = "freebsd"
                )) && interface.is_none()
                {
                    return Err(format!("inbound {tag:?}: autoOutboundsInterface requires a native TUN interface with an index").into());
                }
                let network = control
                    .as_ref()
                    .ok_or("inbound TUN platform has no routing backend")?;
                network
                    .prepare_outbound()
                    .map_err(|error| format!("inbound {tag:?}: {error}"))?;
                let automatic = config.auto_outbounds_interface.eq_ignore_ascii_case("auto");
                let configured = if automatic {
                    ""
                } else {
                    &config.auto_outbounds_interface
                };
                let index = interface.as_ref().map(|info| info.index);
                let auto_tun_index = if automatic { index } else { None };
                let selected = select_outbound_interface(network.as_ref(), index, configured);
                platform.outbound_control = Some(network.clone());
                let binding = match selected {
                    Ok(selected) => {
                        network
                            .sync_outbound(Some(&selected), auto_tun_index)
                            .map_err(|error| format!("inbound {tag:?}: escape FIB: {error}"))?;
                        let _ = logger.log(
                            Level::Info,
                            format_args!(
                                "[tun] update interface {} {}",
                                selected.name, selected.index
                            ),
                        );
                        services.install_outbound(Some(&selected.name))
                    }
                    Err(error) => {
                        if cfg!(windows) && !automatic {
                            return Err(format!("inbound {tag:?}: invalid autoOutboundsInterface {configured:?}: {error}").into());
                        }
                        if cfg!(target_os = "freebsd") {
                            return Err(format!(
                                "inbound {tag:?}: cannot populate escape FIB: {error}"
                            )
                            .into());
                        }
                        // Go logs the failure and leaves the controller
                        // installed with a nil interface: non-loopback dials
                        // then fail instead of leaking past the TUN routes.
                        let _ = logger.log(
                            Level::Info,
                            format_args!("[tun] failed to update interface: {error}"),
                        );
                        services.install_outbound(None)
                    }
                };
                platform.outbound = Some(binding.clone());
                let fixed = configured.to_owned();
                let control = network.clone();
                let log = logger.clone();
                platform.monitor = network
                    .watch_routes(Box::new(move |event| {
                        let result = event.and_then(|()| {
                            let selected =
                                select_outbound_interface(control.as_ref(), index, &fixed)?;
                            control.sync_outbound(Some(&selected), auto_tun_index)?;
                            Ok(selected)
                        });
                        match result {
                            Ok(selected) => binding.update(Some(&selected.name)),
                            Err(error) => {
                                binding.update(None);
                                #[cfg(windows)]
                                let _ = control.sync_outbound(None, None);
                                let _ = log.log(
                                    Level::Info,
                                    format_args!("[tun] failed to refresh interface: {error}"),
                                );
                            }
                        }
                    }))
                    .map_err(|error| format!("inbound {tag:?}: route monitor: {error}"))?;
            }

            #[cfg(windows)]
            if wants_resolver {
                let index = interface
                    .as_ref()
                    .ok_or("Windows TUN DNS requires a native adapter")?
                    .index;
                platform.resolver = Some(windows::install(index));
            }

            if wants_routes {
                let Some(interface) = interface.as_ref() else {
                    return Err(format!(
                        "inbound {tag:?}: autoSystemRoutingTable requires a native TUN interface with an index"
                    )
                    .into());
                };
                let network = control
                    .as_ref()
                    .ok_or("inbound TUN platform has no routing backend")?;
                let applied = AppliedRoutes::apply(
                    network.clone(),
                    interface.index,
                    &config.auto_system_routing_table,
                )
                .map_err(|error| format!("inbound {tag:?}: {error}"))?;
                platform.routes = Some(applied);
                let _ = logger.log(
                    Level::Info,
                    format_args!("{} system routes installed on {}", tag, interface.name),
                );
            }

            if wants_dns {
                let Some(interface) = interface.as_ref() else {
                    return Err(format!(
                        "inbound {tag:?}: unable to set the system DNS (remove autoSystemDnsToGateway to run without): interface not available"
                    )
                    .into());
                };
                #[cfg(any(target_os = "macos", target_os = "freebsd"))]
                let (source, address) = xrustcore_tun::platform::gateway_pair(&config.addresses)
                    .map_err(|e| format!("inbound {tag:?}: unable to set the system DNS: {e}"))?;
                #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
                let Some((source, address)) =
                    xrustcore_tun::platform::system_dns_addrs(&config.addresses)
                else {
                    return Err(format!(
                        "inbound {tag:?}: unable to set the system DNS (remove autoSystemDnsToGateway to run without): no gateway, cannot derive a system DNS address"
                    )
                    .into());
                };
                let dns = platform.dns.insert(SystemDns::native(
                    interface.name.clone(),
                    services.dns_runner(),
                ));
                dns.ensure_clean().map_err(|error| {
                    format!(
                        "inbound {tag:?}: unable to set the system DNS (remove autoSystemDnsToGateway to run without): {error}"
                    )
                })?;
                verify_dns_routing(
                    dispatcher,
                    tag,
                    source,
                    address,
                    config.dns_may_use_system_resolver,
                )
                .await
                .map_err(|error| {
                    format!(
                        "inbound {tag:?}: unable to set the system DNS (remove autoSystemDnsToGateway to run without): no DNS path at {address}:53: {error}"
                    )
                })?;
                dns.apply(address).map_err(|error| {
                    format!(
                        "inbound {tag:?}: unable to set the system DNS (remove autoSystemDnsToGateway to run without): {error}"
                    )
                })?;
                let _ = logger.log(
                    Level::Info,
                    format_args!("[tun] system DNS set to {address} on {}", interface.name),
                );
            }

            Ok(platform)
        }
    }

    pub(crate) async fn close_device(
        &mut self,
        device: &dyn xrustcore_tun::IpDevice,
    ) -> Vec<String> {
        #[cfg(windows)]
        {
            // Stop IP Helper callbacks and restore weak-host settings first.
            // Keep the binding and resolver until adapter routes and WFP
            // have both gone away.
            self.monitor.take();
            if let Some(control) = self.outbound_control.take() {
                let _ = control.sync_outbound(None, None);
            }
            device.close().await;
            self.close()
        }
        #[cfg(not(windows))]
        {
            let warnings = self.close();
            device.close().await;
            warnings
        }
    }

    /// Reverts system DNS, removes routes and drops the outbound binding.
    /// Returns warnings to log; all steps are attempted even if one fails.
    pub(crate) fn close(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        self.monitor.take();
        #[cfg(windows)]
        self.resolver.take();
        if let Some(mut dns) = self.dns.take()
            && let Err(error) = dns.unset()
        {
            warnings.push(format!(
                "failed to revert system DNS; per-link settings may remain until revert succeeds: {error}"
            ));
        }
        if let Some(control) = self.outbound_control.take()
            && let Err(error) = control.sync_outbound(None, None)
        {
            warnings.push(format!("failed to remove escape routes: {error}"));
        }
        if let Some(mut routes) = self.routes.take()
            && let Err(error) = routes.revert()
        {
            warnings.push(error.to_string());
        }
        self.outbound.take();
        warnings
    }
}

impl Drop for TunPlatform {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Mirrors Go `app/dns.DNS.MayUseSystemResolver`: no `dns` section, no name
/// servers, or any nameserver pointed at `localhost` means the system
/// resolver could still be reached and pointing it at the TUN would loop.
pub(crate) fn dns_may_use_system_resolver(config: Option<&dns_proto::Config>) -> bool {
    let Some(config) = config else {
        return true;
    };
    if config.name_server.is_empty() {
        return true;
    }
    config.name_server.iter().any(|server| {
        server
            .address
            .as_ref()
            .and_then(|endpoint| endpoint.address.as_ref())
            .and_then(|address| address.address.as_ref())
            .is_some_and(|address| {
                matches!(
                    address,
                    ip_or_domain::Address::Domain(host) if host.eq_ignore_ascii_case("localhost")
                )
            })
    })
}

/// Go `verifyDNSRouting`: checks that a DNS query from the TUN interface
/// address to the derived gateway address would be routed to a DNS outbound
/// and that the internal resolver cannot loop back through the system
/// resolver.
pub(crate) async fn verify_dns_routing(
    dispatcher: &Dispatcher,
    inbound_tag: &str,
    source: IpAddr,
    address: IpAddr,
    dns_may_use_system_resolver: bool,
) -> Result<(), String> {
    if source.is_ipv4() != address.is_ipv4() {
        return Err(format!("invalid source address {source}"));
    }
    if dns_may_use_system_resolver {
        return Err(
            "DNS configuration may resolve through the system resolver, takeover would loop".into(),
        );
    }
    let source_destination = Destination::new(
        Network::Udp,
        Address::from(source),
        Port::new(PROBE_SOURCE_PORT),
    )
    .map_err(|error| format!("invalid source address {source}: {error}"))?;
    let target = Destination::new(Network::Udp, Address::from(address), Port::new(53))
        .map_err(|error| format!("invalid DNS address {address}: {error}"))?;
    let inbound = Inbound {
        source: Some(source_destination),
        tag: inbound_tag.to_owned(),
        name: "tun".into(),
        ..Inbound::default()
    };
    let outbound = SessionOutbound {
        original_target: Some(target.clone()),
        target: Some(target.clone()),
        ..SessionOutbound::default()
    };
    let content = Content::default();
    let context = RouteContext {
        inbound: Some(&inbound),
        outbound: Some(&outbound),
        content: Some(&content),
        ..RouteContext::default()
    }
    .with_target(&target);

    let table = dispatcher.routing.snapshot();
    let Some((router, _)) = table.compiled.as_ref() else {
        return Err(format!(
            "no route for {address}:53: router feature unavailable or no rules"
        ));
    };
    let tag = if let Some(script) = &table.script {
        let input = crate::routing::script_input(&context);
        let health = dispatcher.health();
        script
            .pick_route(input, Some(router), health.as_ref())
            .await
            .map_err(|error| format!("no route for {address}:53: {error}"))?
            .ok_or_else(|| format!("no route for {address}:53"))?
            .outbound_tag
    } else {
        let route = router.match_route(&context);
        if route.rule_index.is_none() {
            return Err(format!("no route for {address}:53"));
        }
        if route.balancer_tag.is_some() && route.used_default {
            return Err(format!(
                "no route for {address}:53: no available outbound in balancer"
            ));
        }
        route.outbound_tag.to_owned()
    };
    let outbound = table
        .tagged(&tag)
        .ok_or_else(|| format!("outbound {tag} does not exist"))?;
    if !matches!(&outbound.handler, OutboundHandler::Dns(_)) {
        return Err(format!("outbound {} does not handle DNS", outbound.tag));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use xrustcore_dns::{DnsClient, DnsClientConfig};
    use xrustcore_proto::xray::{
        app::{
            dns::NameServer,
            router::{self, routing_rule::TargetTag},
        },
        common::{
            geodata::{self, ip_rule},
            net::{
                Endpoint, IpOrDomain, Network as ProtoNetwork, PortList, PortRange, ip_or_domain,
            },
        },
        transport::internet::DomainStrategy,
    };
    use xrustcore_transport::MemoryStreamConfig;
    use xrustcore_tun::{
        IpPrefix,
        platform::{AddressFamily, InterfaceInfo, RouteInfo, SystemRoute},
    };
    use xrustcore_util::PlatformEnv;

    use super::*;
    use crate::{
        dns_outbound::DnsOutbound,
        geo::GeoAssets,
        routing::RoutingState,
        stats::{Traffic, UserStats},
        tun::{TunFlowAdmission, TunInboundConfig},
    };

    fn dns_outbound(env: &PlatformEnv) -> OutboundHandler {
        let mut geo = GeoAssets::new(env);
        let outbound = DnsOutbound::new(
            Default::default(),
            Duration::from_secs(300),
            MemoryStreamConfig::default(),
            DomainStrategy::default(),
            &mut geo,
        )
        .unwrap();
        OutboundHandler::Dns(Arc::new(outbound))
    }

    fn outbound(tag: &str, handler: OutboundHandler) -> crate::dispatch::Outbound {
        crate::dispatch::Outbound {
            sender: Default::default(),
            tag: tag.to_owned(),
            handler,
            traffic: Traffic::disabled(),
        }
    }

    fn dispatcher(env: &PlatformEnv, rules: Vec<router::RoutingRule>) -> Dispatcher {
        dispatcher_with_script(env, rules, String::new())
    }

    fn dispatcher_with_script(
        env: &PlatformEnv,
        rules: Vec<router::RoutingRule>,
        script: String,
    ) -> Dispatcher {
        let outbounds = vec![
            outbound("direct", OutboundHandler::Blackhole),
            outbound("dns", dns_outbound(env)),
            outbound("block", OutboundHandler::Blackhole),
        ];
        let dns = Arc::new(DnsClient::new(DnsClientConfig::default()).unwrap());
        let logger = Arc::new(crate::log::RuntimeLogger::new(None).unwrap());
        let routing = RoutingState::new(
            Some(router::Config {
                rule: rules,
                script,
                ..Default::default()
            }),
            outbounds,
            Vec::new(),
            env,
            dns.clone(),
            logger,
            None,
        )
        .unwrap();
        Dispatcher::new(
            Arc::new(routing),
            dns,
            None,
            env,
            None,
            UserStats {
                registry: None,
                policy: None,
            },
            crate::vless_udp::xudp_base_key(env).unwrap(),
        )
    }

    fn port53_rule() -> router::RoutingRule {
        router::RoutingRule {
            inbound_tag: vec!["tun".into()],
            port_list: Some(PortList {
                range: vec![PortRange { from: 53, to: 53 }],
            }),
            target_tag: Some(TargetTag::Tag("dns".into())),
            ..Default::default()
        }
    }

    fn source_rule(ip: [u8; 4]) -> router::RoutingRule {
        router::RoutingRule {
            source_ip: vec![geodata::IpRule {
                value: Some(ip_rule::Value::Custom(geodata::CidrRule {
                    cidr: Some(geodata::Cidr {
                        ip: ip.to_vec(),
                        prefix: 32,
                    }),
                    reverse_match: false,
                })),
            }],
            target_tag: Some(TargetTag::Tag("block".into())),
            ..Default::default()
        }
    }

    async fn verify(
        env: &PlatformEnv,
        with_dns_app: bool,
        servers: Vec<NameServer>,
        rules: Vec<router::RoutingRule>,
        source: &str,
        address: &str,
    ) -> Result<(), String> {
        let dispatcher = dispatcher(env, rules);
        let dns_may = dns_may_use_system_resolver(
            with_dns_app
                .then(|| dns_proto::Config {
                    name_server: servers,
                    ..Default::default()
                })
                .as_ref(),
        );
        verify_dns_routing(
            &dispatcher,
            "tun",
            source.parse().unwrap(),
            address.parse().unwrap(),
            dns_may,
        )
        .await
    }

    fn udp_server(ip: [u8; 4]) -> NameServer {
        NameServer {
            address: Some(Endpoint {
                network: ProtoNetwork::Udp.into(),
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(ip.to_vec())),
                }),
                port: 53,
            }),
            ..Default::default()
        }
    }

    fn local_server() -> NameServer {
        NameServer {
            address: Some(Endpoint {
                network: ProtoNetwork::Udp.into(),
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Domain("localhost".into())),
                }),
                port: 53,
            }),
            ..Default::default()
        }
    }

    type VerifyCase<'a> = (
        &'a str,
        bool,
        Vec<NameServer>,
        Vec<router::RoutingRule>,
        &'a str,
    );

    #[tokio::test]
    async fn verify_dns_routing_uses_active_script() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tun.lua");
        for (rules, tag, valid) in [
            (vec![], "dns", true),
            (vec![port53_rule()], "block", false),
            (vec![port53_rule()], "", false),
        ] {
            std::fs::write(
                &path,
                format!(
                    r#"
                function HandleRoute(ctx, inbound, source, target, _, domain, network)
                    assert(inbound == "tun" and source == 49152 and target == 53)
                    assert(domain == "" and network == 3)
                    assert(ctx:GetSourceIPs()[1]:String() == "192.168.100.1")
                    assert(ctx:GetTargetIPs()[1]:String() == "192.168.100.2")
                    return "{tag}"
                end
            "#
                ),
            )
            .unwrap();
            let dispatcher = dispatcher_with_script(
                &PlatformEnv::default(),
                rules,
                path.to_string_lossy().into_owned(),
            );
            dispatcher.start_scripts().unwrap();
            let result = verify_dns_routing(
                &dispatcher,
                "tun",
                "192.168.100.1".parse().unwrap(),
                "192.168.100.2".parse().unwrap(),
                false,
            )
            .await;
            assert_eq!(result.is_ok(), valid, "{result:?}");
            dispatcher.shutdown().await;
        }
    }

    #[tokio::test]
    async fn verify_dns_routing_decisions_match_go() {
        let env = PlatformEnv::default();
        let upstream = udp_server([9, 9, 9, 9]);
        let cases: Vec<VerifyCase<'_>> = vec![
            (
                "independent upstream reaches the dns outbound",
                true,
                vec![upstream.clone()],
                vec![port53_rule()],
                "",
            ),
            (
                "no dns section falls back to the system resolver",
                false,
                vec![],
                vec![port53_rule()],
                "system resolver",
            ),
            (
                "dns section without name servers falls back too",
                true,
                vec![],
                vec![port53_rule()],
                "system resolver",
            ),
            (
                "a local name server alongside an independent one",
                true,
                vec![upstream.clone(), local_server()],
                vec![port53_rule()],
                "system resolver",
            ),
            (
                "a rule on the interface address diverts the real query",
                true,
                vec![upstream.clone()],
                vec![source_rule([192, 168, 100, 1]), port53_rule()],
                "does not handle DNS",
            ),
            (
                "a rule on another address does not match it",
                true,
                vec![upstream.clone()],
                vec![source_rule([10, 0, 0, 1]), port53_rule()],
                "",
            ),
            (
                "no rule matches the query",
                true,
                vec![upstream.clone()],
                vec![],
                "no route",
            ),
        ];
        for (name, with_dns_app, servers, rules, expected) in cases {
            let result = verify(
                &env,
                with_dns_app,
                servers,
                rules,
                "192.168.100.1",
                "192.168.100.2",
            )
            .await;
            match expected {
                "" => assert!(result.is_ok(), "{name}: {result:?}"),
                expected => {
                    let error = result.expect_err(name);
                    assert!(
                        error.contains(expected),
                        "{name}: error {error:?} does not contain {expected:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn verify_dns_routing_ipv6_and_family_mismatch() {
        let env = PlatformEnv::default();
        let servers = vec![udp_server([9, 9, 9, 9])];
        assert!(
            verify(
                &env,
                true,
                servers.clone(),
                vec![port53_rule()],
                "fc00::1",
                "fc00::2"
            )
            .await
            .is_ok()
        );
        let error = verify(
            &env,
            true,
            servers,
            vec![port53_rule()],
            "192.168.100.1",
            "fc00::2",
        )
        .await
        .unwrap_err();
        assert!(error.contains("invalid source address"), "{error}");
    }

    #[test]
    fn dns_may_use_system_resolver_config_decisions() {
        assert!(dns_may_use_system_resolver(None));
        assert!(dns_may_use_system_resolver(Some(
            &dns_proto::Config::default()
        )));
        let independent = dns_proto::Config {
            name_server: vec![udp_server([9, 9, 9, 9])],
            ..Default::default()
        };
        assert!(!dns_may_use_system_resolver(Some(&independent)));
        let mixed = dns_proto::Config {
            name_server: vec![udp_server([9, 9, 9, 9]), local_server()],
            ..Default::default()
        };
        assert!(dns_may_use_system_resolver(Some(&mixed)));
    }

    struct MockControl {
        events: Mutex<Vec<String>>,
        fail_add: AtomicUsize,
        default_index: AtomicUsize,
        simulate_monitor: bool,
        mirror: Mutex<Vec<Option<u32>>>,
    }

    impl Default for MockControl {
        fn default() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                fail_add: AtomicUsize::new(usize::MAX),
                default_index: AtomicUsize::new(2),
                simulate_monitor: false,
                mirror: Mutex::default(),
            }
        }
    }

    impl NetworkControl for MockControl {
        fn sync_outbound(
            &self,
            selected: Option<&InterfaceInfo>,
            auto_tun_index: Option<u32>,
        ) -> io::Result<()> {
            assert_eq!(auto_tun_index, selected.map(|_| 9));
            self.mirror.lock().unwrap().push(selected.map(|i| i.index));
            Ok(())
        }

        fn watch_routes(
            &self,
            refresh: Box<dyn Fn(io::Result<()>) + Send>,
        ) -> io::Result<Option<Box<dyn Send + Sync>>> {
            if self.simulate_monitor {
                refresh(Err(io::Error::other("route event failed")));
                self.default_index.store(3, Ordering::SeqCst);
                refresh(Ok(()));
            }
            Ok(None)
        }

        fn add_route(&self, route: &SystemRoute) -> io::Result<()> {
            let index = self.events.lock().unwrap().len();
            if self.fail_add.load(Ordering::SeqCst) == index {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("add-fail {}", route.prefix));
                return Err(io::Error::other("route add boom"));
            }
            self.events
                .lock()
                .unwrap()
                .push(format!("add {}", route.prefix));
            Ok(())
        }

        fn delete_route(&self, route: &SystemRoute) -> io::Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(format!("del {}", route.prefix));
            Ok(())
        }

        fn interface_by_name(&self, name: &str) -> io::Result<InterfaceInfo> {
            Ok(InterfaceInfo {
                index: if name == "tun0" { 9 } else { 2 },
                name: name.to_owned(),
                up: true,
                loopback: false,
            })
        }

        fn interface_by_index(&self, index: u32) -> io::Result<InterfaceInfo> {
            Ok(InterfaceInfo {
                index,
                name: match index {
                    1 => "lo",
                    3 => "eth1",
                    _ => "eth0",
                }
                .into(),
                up: true,
                loopback: index == 1,
            })
        }

        fn routes(&self, family: AddressFamily) -> io::Result<Vec<RouteInfo>> {
            Ok(if family == AddressFamily::Ipv4 {
                vec![RouteInfo {
                    prefix_len: 0,
                    ifindex: self.default_index.load(Ordering::SeqCst) as u32,
                    priority: 1,
                    has_destination: false,
                }]
            } else {
                Vec::new()
            })
        }
    }

    struct OutboundGuard {
        drops: Arc<AtomicUsize>,
        installs: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl Binding for OutboundGuard {
        fn update(&self, name: Option<&str>) {
            self.installs.lock().unwrap().push(name.map(str::to_owned));
        }
    }

    impl Drop for OutboundGuard {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct MockRunner {
        calls: Arc<Mutex<Vec<String>>>,
        fail: Arc<Mutex<Option<String>>>,
    }

    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[&str]) -> io::Result<()> {
            let mut call = vec![program.to_owned()];
            call.extend(args.iter().map(|value| (*value).to_owned()));
            self.calls.lock().unwrap().push(call.join(" "));
            if let Some(action) = self.fail.lock().unwrap().as_deref()
                && args.first() == Some(&action)
            {
                return Err(io::Error::other("dns boom"));
            }
            Ok(())
        }
    }

    struct MockServices {
        control: Arc<MockControl>,
        calls: Arc<Mutex<Vec<String>>>,
        fail_dns: Arc<Mutex<Option<String>>>,
        installs: Arc<Mutex<Vec<Option<String>>>>,
        drops: Arc<AtomicUsize>,
    }

    impl MockServices {
        fn new() -> Self {
            Self {
                control: Arc::new(MockControl::default()),
                calls: Arc::default(),
                fail_dns: Arc::default(),
                installs: Arc::default(),
                drops: Arc::default(),
            }
        }
    }

    impl PlatformServices for MockServices {
        fn network(&self, _: &TunInboundConfig) -> io::Result<Arc<dyn NetworkControl>> {
            Ok(self.control.clone())
        }

        fn dns_runner(&self) -> Arc<dyn CommandRunner> {
            Arc::new(MockRunner {
                calls: self.calls.clone(),
                fail: self.fail_dns.clone(),
            })
        }

        fn install_outbound(&self, interface: Option<&str>) -> Arc<dyn Binding> {
            self.installs
                .lock()
                .unwrap()
                .push(interface.map(str::to_owned));
            Arc::new(OutboundGuard {
                drops: self.drops.clone(),
                installs: self.installs.clone(),
            })
        }
    }

    fn test_config() -> TunInboundConfig {
        let interface = IpPrefix::new("192.168.100.1".parse().unwrap(), 30).unwrap();
        let route = IpPrefix::new("198.51.100.0".parse().unwrap(), 24).unwrap();
        TunInboundConfig {
            #[cfg(windows)]
            windows: Default::default(),
            #[cfg(not(windows))]
            name: "tun0".into(),
            mtu: 1500,
            addresses: vec![interface],
            user_level: 0,
            idle_timeout: Duration::from_secs(300),
            handshake_timeout: Duration::from_secs(16),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
            reject_udp_443: false,
            pacer: None,
            admission: Arc::new(std::sync::RwLock::new(None::<TunFlowAdmission>)),
            tun_fd_env: None,
            auto_system_routing_table: vec![route],
            auto_system_dns_to_gateway: true,
            auto_outbounds_interface: "auto".into(),
            dns_may_use_system_resolver: false,
        }
    }

    fn test_dispatcher(env: &PlatformEnv) -> Dispatcher {
        dispatcher(env, vec![port53_rule()])
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    #[tokio::test]
    async fn monitor_fails_closed_recovers_and_cleans_mirror_on_route_failure() {
        let env = PlatformEnv::default();
        let mut services = MockServices::new();
        Arc::get_mut(&mut services.control)
            .unwrap()
            .simulate_monitor = true;
        services.control.fail_add.store(0, Ordering::SeqCst);
        let result = TunPlatform::apply_with(
            "tun",
            &test_config(),
            Some(InterfaceRef {
                name: "tun0".into(),
                index: 9,
            }),
            &test_dispatcher(&env),
            &Arc::new(RuntimeLogger::default()),
            &services,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(
            *services.installs.lock().unwrap(),
            [Some("eth0".into()), None, Some("eth1".into())]
        );
        assert_eq!(
            *services.control.mirror.lock().unwrap(),
            [Some(2), Some(3), None]
        );
        assert_eq!(services.drops.load(Ordering::SeqCst), 1);
        assert!(services.calls.lock().unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn applies_and_reverts_routes_outbound_interface_and_dns() {
        let env = PlatformEnv::default();
        let dispatcher = test_dispatcher(&env);
        let services = MockServices::new();
        let logger = Arc::new(RuntimeLogger::default());
        let mut platform = TunPlatform::apply_with(
            "tun",
            &test_config(),
            Some(InterfaceRef {
                name: "tun0".into(),
                index: 9,
            }),
            &dispatcher,
            &logger,
            &services,
        )
        .await
        .unwrap();
        assert_eq!(
            services.control.events.lock().unwrap().as_slice(),
            ["add 198.51.100.0/24"]
        );
        assert_eq!(
            services.installs.lock().unwrap().as_slice(),
            [Some("eth0".to_owned())]
        );
        assert_eq!(
            services.calls.lock().unwrap().as_slice(),
            [
                "resolvectl dns tun0 192.168.100.2",
                "resolvectl domain tun0 ~.",
                "resolvectl default-route tun0 true"
            ]
        );
        let warnings = platform.close();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(services.drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            services.control.events.lock().unwrap().as_slice(),
            ["add 198.51.100.0/24", "del 198.51.100.0/24"]
        );
        assert_eq!(
            services.calls.lock().unwrap().as_slice(),
            [
                "resolvectl dns tun0 192.168.100.2",
                "resolvectl domain tun0 ~.",
                "resolvectl default-route tun0 true",
                "resolvectl revert tun0"
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn route_failure_rolls_back_outbound_binding_and_skips_dns() {
        let env = PlatformEnv::default();
        let dispatcher = test_dispatcher(&env);
        let services = MockServices::new();
        services.control.fail_add.store(0, Ordering::SeqCst);
        let logger = Arc::new(RuntimeLogger::default());
        let error = TunPlatform::apply_with(
            "tun",
            &test_config(),
            Some(InterfaceRef {
                name: "tun0".into(),
                index: 9,
            }),
            &dispatcher,
            &logger,
            &services,
        )
        .await
        .err()
        .unwrap()
        .to_string();
        assert!(
            error.contains("failed to add system route 198.51.100.0/24"),
            "{error}"
        );
        assert_eq!(
            services.installs.lock().unwrap().as_slice(),
            [Some("eth0".to_owned())]
        );
        assert_eq!(services.drops.load(Ordering::SeqCst), 1);
        assert!(services.calls.lock().unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dns_preflight_failure_reverts_routes_and_binding() {
        let env = PlatformEnv::default();
        let dispatcher = dispatcher(&env, vec![]);
        let services = MockServices::new();
        let logger = Arc::new(RuntimeLogger::default());
        let error = TunPlatform::apply_with(
            "tun",
            &test_config(),
            Some(InterfaceRef {
                name: "tun0".into(),
                index: 9,
            }),
            &dispatcher,
            &logger,
            &services,
        )
        .await
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("no DNS path at 192.168.100.2:53"), "{error}");
        assert!(error.contains("no route"), "{error}");
        assert_eq!(services.drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            services.control.events.lock().unwrap().as_slice(),
            ["add 198.51.100.0/24", "del 198.51.100.0/24"]
        );
        assert!(services.calls.lock().unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dns_command_failure_rolls_back_routes_and_binding() {
        let env = PlatformEnv::default();
        let dispatcher = test_dispatcher(&env);
        let services = MockServices::new();
        *services.fail_dns.lock().unwrap() = Some("domain".into());
        let logger = Arc::new(RuntimeLogger::default());
        let error = TunPlatform::apply_with(
            "tun",
            &test_config(),
            Some(InterfaceRef {
                name: "tun0".into(),
                index: 9,
            }),
            &dispatcher,
            &logger,
            &services,
        )
        .await
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("unable to set the system DNS"), "{error}");
        assert!(error.contains("resolvectl domain failed"), "{error}");
        assert_eq!(services.drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            services.control.events.lock().unwrap().as_slice(),
            ["add 198.51.100.0/24", "del 198.51.100.0/24"]
        );
        assert_eq!(
            services.calls.lock().unwrap().as_slice(),
            [
                "resolvectl dns tun0 192.168.100.2",
                "resolvectl domain tun0 ~.",
                "resolvectl revert tun0"
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn missing_native_interface_errors_for_routes_and_dns() {
        let env = PlatformEnv::default();
        let dispatcher = test_dispatcher(&env);
        let services = MockServices::new();
        let logger = Arc::new(RuntimeLogger::default());
        let error =
            TunPlatform::apply_with("tun", &test_config(), None, &dispatcher, &logger, &services)
                .await
                .err()
                .unwrap()
                .to_string();
        assert!(error.contains("requires a native TUN interface"), "{error}");
        assert_eq!(services.drops.load(Ordering::SeqCst), 1);
        assert_eq!(services.installs.lock().unwrap().as_slice(), [None]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn no_platform_options_is_a_noop() {
        let env = PlatformEnv::default();
        let dispatcher = test_dispatcher(&env);
        let services = MockServices::new();
        let logger = Arc::new(RuntimeLogger::default());
        let mut config = test_config();
        config.auto_system_routing_table.clear();
        config.auto_system_dns_to_gateway = false;
        config.auto_outbounds_interface.clear();
        let mut platform =
            TunPlatform::apply_with("tun", &config, None, &dispatcher, &logger, &services)
                .await
                .unwrap();
        platform.close();
        assert!(services.control.events.lock().unwrap().is_empty());
        assert!(services.installs.lock().unwrap().is_empty());
        assert!(services.calls.lock().unwrap().is_empty());
    }
}
