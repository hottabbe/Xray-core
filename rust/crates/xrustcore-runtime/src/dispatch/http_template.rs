//! The Go `fillRequestHeader` data model. Native values keep the distinction
//! between a Stringer, its underlying Go kind, and its fields/methods.

use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use gotmpl::{NativeValue, Template, TemplateError, Value, ValueFunc};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    ProxyError,
    http::{Headers, MAX_HEADER_BYTES},
};

pub(super) fn expand_http_headers(
    headers: &Headers,
    source: Option<&Destination>,
    target: &Destination,
) -> Result<Headers, ProxyError> {
    if headers.is_empty() {
        return Ok(Headers::new());
    }
    let placeholder = Destination {
        network: Network::Tcp,
        address: Address::Ipv4(Ipv4Addr::UNSPECIFIED),
        port: Port::default(),
    };
    let (source, target) = (
        destination(source.unwrap_or(&placeholder)),
        destination(target),
    );
    const DATA: &str = "struct { Source net.Destination; Target net.Destination }";
    let data = GoValue::new(DATA, format!("{{{source} {target}}}"))
        .syntax(format!(
            "{DATA}{{Source:{}, Target:{}}}",
            go_syntax(&source),
            go_syntax(&target)
        ))
        .comparable()
        .fields(move |name| {
            Some(Ok(match name {
                "Source" => source.clone(),
                "Target" => target.clone(),
                _ => return None,
            }))
        });

    let mut expanded = Headers::new();
    for header in headers.entries() {
        let mut output = HeaderValue(String::new());
        Template::new(&header.name)
            .max_range_iters(65_536)
            .parse(&header.value)
            .and_then(|template| template.execute_fmt(&mut output, &data))
            .map_err(|error| {
                io::Error::other(format!(
                    "failed to fill out HTTP proxy header {:?}: {error}",
                    header.name
                ))
            })?;
        expanded.append(header.name.clone(), output.0);
    }
    Ok(expanded)
}

struct HeaderValue(String);

impl fmt::Write for HeaderValue {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if self.0.len().saturating_add(value.len()) > MAX_HEADER_BYTES {
            return Err(fmt::Error);
        }
        self.0.push_str(value);
        Ok(())
    }
}

type FieldLookup = dyn Fn(&str) -> Option<gotmpl::Result<Value>> + Send + Sync;
type MethodLookup = dyn Fn(&str) -> Option<ValueFunc> + Send + Sync;

struct GoValue {
    name: &'static str,
    text: String,
    syntax: Option<String>,
    basic: Option<Value>,
    stringer: bool,
    comparable: bool,
    nil: bool,
    fields: Option<Box<FieldLookup>>,
    methods: Option<Box<MethodLookup>>,
}

impl GoValue {
    fn new(name: &'static str, text: impl Into<String>) -> Self {
        Self {
            name,
            text: text.into(),
            syntax: None,
            basic: None,
            stringer: false,
            comparable: false,
            nil: false,
            fields: None,
            methods: None,
        }
    }

    fn basic(mut self, basic: Value) -> Self {
        self.basic = Some(basic);
        self
    }

    fn syntax(mut self, syntax: String) -> Self {
        self.syntax = Some(syntax);
        self
    }

    fn stringer(mut self) -> Self {
        self.stringer = true;
        self
    }

    fn comparable(mut self) -> Self {
        self.comparable = true;
        self
    }

    fn nil(mut self) -> Self {
        self.nil = true;
        self
    }

    fn methods(
        mut self,
        methods: impl Fn(&str) -> Option<ValueFunc> + Send + Sync + 'static,
    ) -> Self {
        self.methods = Some(Box::new(methods));
        self
    }

    fn fields(
        mut self,
        fields: impl Fn(&str) -> Option<gotmpl::Result<Value>> + Send + Sync + 'static,
    ) -> Value {
        self.fields = Some(Box::new(fields));
        self.into()
    }
}

impl From<GoValue> for Value {
    fn from(value: GoValue) -> Self {
        Self::Native(Arc::new(value))
    }
}

impl fmt::Display for GoValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl NativeValue for GoValue {
    fn type_name(&self) -> &'static str {
        self.name
    }

    fn field(&self, name: &str) -> Option<gotmpl::Result<Value>> {
        self.fields.as_ref()?(name)
    }

    fn method(&self, name: &str) -> Option<ValueFunc> {
        self.methods.as_ref()?(name)
    }

    fn basic(&self) -> Option<&Value> {
        self.basic.as_ref()
    }

    fn is_stringer(&self) -> bool {
        self.stringer
    }

    fn go_syntax(&self) -> Option<&str> {
        self.syntax.as_deref()
    }

    fn comparison_key(&self) -> Option<&str> {
        self.syntax.as_deref().filter(|_| self.comparable)
    }

    fn is_nil(&self) -> bool {
        self.nil || matches!(self.basic, Some(Value::Nil))
    }
}

fn text(value: impl Into<Arc<str>>) -> Value {
    Value::String(value.into())
}

fn method_error(message: &str) -> Option<gotmpl::Result<Value>> {
    Some(Err(TemplateError::Exec(message.to_owned())))
}

fn go_syntax(value: &Value) -> &str {
    match value {
        Value::Native(value) => value.go_syntax().unwrap_or_default(),
        _ => "",
    }
}

fn destination(dest: &Destination) -> Value {
    let address = address(&dest.address);
    let port = dest.port.get();
    let transport = dest.network;
    let net_addr = if transport == Network::Unix {
        address.to_string()
    } else {
        format!("{address}:{port}")
    };
    let display = format!("{transport}:{net_addr}");
    let raw = dest.address.clone();
    let address_syntax = go_syntax(&address);
    GoValue::new("net.Destination", display.clone())
        .stringer()
        .syntax(format!(
            "net.Destination{{Address:{address_syntax}, Port:{port:#x}, Network:{}}}",
            network_number(transport)
        ))
        .comparable()
        .fields(move |name| {
            Some(Ok(match name {
                "Address" => address.clone(),
                "Port" => go_port(port, false),
                "Network" => network(transport, false),
                "IsValid" => Value::Bool(true),
                "NetAddr" => text(net_addr.as_str()),
                "RawNetAddr" => raw_net_addr(transport, &raw, port),
                "String" => text(display.as_str()),
                _ => return None,
            }))
        })
}

fn go_port(port: u16, primitive: bool) -> Value {
    let value = GoValue::new(
        if primitive { "uint16" } else { "net.Port" },
        port.to_string(),
    )
    .basic(Value::Uint(u64::from(port)))
    .syntax(format!("{port:#x}"));
    if primitive {
        value.into()
    } else {
        value.stringer().fields(move |name| {
            Some(Ok(match name {
                "String" => text(port.to_string()),
                "Value" => go_port(port, true),
                _ => return None,
            }))
        })
    }
}

fn network_number(network: Network) -> i64 {
    match network {
        Network::Tcp => 2,
        Network::Udp => 3,
        Network::Unix => 4,
    }
}

const NETWORK_DESCRIPTOR: &str = "EnumDescriptor{Syntax: proto3, FullName: xray.common.net.Network, Values: [{Name: Unknown}, {Name: TCP, Number: 2}, {Name: UDP, Number: 3}, {Name: UNIX, Number: 4}]}";

fn network_descriptor() -> Value {
    GoValue::new("*filedesc.Enum", NETWORK_DESCRIPTOR)
        .stringer()
        .fields(|name| {
            Some(Ok(match name {
                "Name" => GoValue::new("protoreflect.Name", "Network")
                    .basic(text("Network"))
                    .into(),
                "FullName" => GoValue::new("protoreflect.FullName", "xray.common.net.Network")
                    .basic(text("xray.common.net.Network"))
                    .into(),
                "Index" => Value::Int(0),
                "IsPlaceholder" | "IsClosed" => Value::Bool(false),
                "Syntax" => GoValue::new("protoreflect.Syntax", "proto3")
                    .basic(Value::Int(3))
                    .stringer()
                    .into(),
                _ => return None,
            }))
        })
}

fn network(network: Network, pointer: bool) -> Value {
    let system = network.to_string();
    let display = system.to_ascii_uppercase();
    let number = network_number(network);
    let mut value = GoValue::new(
        if pointer {
            "*net.Network"
        } else {
            "net.Network"
        },
        display.clone(),
    )
    .basic(Value::Int(number))
    .stringer();
    if !pointer {
        value = value.syntax(number.to_string());
    }
    value.fields(move |name| Some(Ok(match name {
        "String" => text(display.as_str()),
        "SystemString" => text(system.as_str()),
        "Number" => GoValue::new("protoreflect.EnumNumber", number.to_string())
            .basic(Value::Int(number)).into(),
        "Enum" => self::network(network, true),
        "Descriptor" => network_descriptor(),
        "Type" => GoValue::new("*impl.EnumInfo", format!("&{{net.Network {NETWORK_DESCRIPTOR}}}"))
            .fields(|field| match field {
                "Descriptor" | "Desc" => Some(Ok(network_descriptor())),
                _ => None,
            }),
        "EnumDescriptor" => return method_error(
            "invalid function signature for EnumDescriptor: second return value should be error; is []int"),
        _ => return None,
    })))
}

fn family(number: u8) -> Value {
    GoValue::new("net.AddressFamily", number.to_string())
        .basic(Value::Uint(u64::from(number)))
        .syntax(format!("{number:#x}"))
        .fields(move |name| {
            Some(Ok(Value::Bool(match name {
                "IsIPv4" => number == 0,
                "IsIPv6" => number == 1,
                "IsIP" => number < 2,
                "IsDomain" => number == 2,
                _ => return None,
            })))
        })
}

fn address(address: &Address) -> Value {
    let (name, number, value, syntax) = match address {
        Address::Ipv4(ip) => (
            "net.ipv4Address",
            0,
            byte_list(&ip.octets()),
            byte_syntax("net.ipv4Address", &ip.octets()),
        ),
        Address::Ipv6(ip) => (
            "net.ipv6Address",
            1,
            byte_list(&ip.octets()),
            byte_syntax("net.ipv6Address", &ip.octets()),
        ),
        Address::Domain(name) | Address::Unix(name) => (
            "net.domainAddress",
            2,
            text(name.as_str()),
            format!("{name:?}"),
        ),
    };
    let (display, ip) = match address {
        Address::Ipv4(ip) => (address.to_string(), Some(IpAddr::V4(*ip))),
        Address::Ipv6(ip) => (address.to_string(), Some(IpAddr::V6(*ip))),
        Address::Domain(name) | Address::Unix(name) => (name.clone(), None),
    };
    let value = GoValue::new(name, display.clone())
        .basic(value)
        .syntax(syntax)
        .stringer();
    let value = if ip.is_some() {
        value.comparable()
    } else {
        value
    };
    value.fields(move |name| {
        Some(Ok(match name {
            "String" => text(display.as_str()),
            "Family" => family(number),
            "IP" => match ip {
                Some(ip) => ip_value(ip, false),
                None => {
                    return method_error("error calling IP: Calling IP() on a DomainAddress.");
                }
            },
            "Domain" => match ip {
                None => text(display.as_str()),
                Some(IpAddr::V4(_)) => {
                    return method_error(
                        "error calling Domain: Calling Domain() on an IPv4Address.",
                    );
                }
                Some(IpAddr::V6(_)) => {
                    return method_error(
                        "error calling Domain: Calling Domain() on an IPv6Address.",
                    );
                }
            },
            _ => return None,
        }))
    })
}

fn byte_list(bytes: &[u8]) -> Value {
    Value::List(bytes.iter().copied().map(Value::byte).collect())
}

fn byte_syntax(name: &str, bytes: &[u8]) -> String {
    let values: Vec<_> = bytes.iter().map(|byte| format!("{byte:#x}")).collect();
    format!("{name}{{{}}}", values.join(", "))
}

fn ip_value(ip: IpAddr, mapped: bool) -> Value {
    let bytes = match ip {
        IpAddr::V4(ip) if mapped => ip.to_ipv6_mapped().octets().to_vec(),
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    GoValue::new("net.IP", ip.to_string())
        .basic(byte_list(&bytes)).stringer()
        .syntax(byte_syntax("net.IP", &bytes))
        .methods(move |name| {
            if name != "Equal" { return None; }
            Some(Arc::new(move |args| {
                let [other] = args else {
                    return Err(TemplateError::ArgCount { name: "Equal".into(), expected: 1, got: args.len() });
                };
                let other = match other {
                    Value::Nil => return Ok(Value::Bool(false)),
                    Value::Native(other) if other.type_name() == "net.IP" => other,
                    other => return Err(TemplateError::TypeMismatch { expected: "net.IP", got: other.type_name() }),
                };
                Ok(Value::Bool(!other.is_nil() && other.to_string() == ip.to_string()))
            }))
        })
        .fields(move |name| Some(Ok(match name {
            "String" => text(ip.to_string()),
            "MarshalText" => byte_list(ip.to_string().as_bytes()),
            "To4" if ip.is_ipv4() => ip_value(ip, false),
            "To4" => GoValue::new("net.IP", "<nil>").basic(Value::List(Arc::from([])))
                .stringer().nil().syntax("net.IP(nil)".into()).into(),
            "To16" => ip_value(ip, true),
            "IsUnspecified" => Value::Bool(ip.is_unspecified()),
            "IsLoopback" => Value::Bool(ip.is_loopback()),
            "IsMulticast" => Value::Bool(ip.is_multicast()),
            "IsPrivate" => Value::Bool(match ip {
                IpAddr::V4(ip) => ip.is_private(),
                IpAddr::V6(ip) => ip.is_unique_local(),
            }),
            "IsInterfaceLocalMulticast" => Value::Bool(matches!(ip, IpAddr::V6(ip) if ip.octets()[0] == 0xff && ip.octets()[1] & 15 == 1)),
            "IsLinkLocalMulticast" => Value::Bool(match ip {
                IpAddr::V4(ip) => ip.octets()[..3] == [224, 0, 0],
                IpAddr::V6(ip) => ip.octets()[0] == 0xff && ip.octets()[1] & 15 == 2,
            }),
            "IsLinkLocalUnicast" => Value::Bool(is_link_local(ip)),
            "IsGlobalUnicast" => Value::Bool(!ip.is_unspecified() && !ip.is_loopback()
                && !ip.is_multicast() && !is_link_local(ip) && ip != IpAddr::V4(Ipv4Addr::BROADCAST)),
            "DefaultMask" => default_mask(ip),
            _ => return None,
        })))
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

fn default_mask(ip: IpAddr) -> Value {
    let mask: &[u8] = match ip {
        IpAddr::V4(ip) => match ip.octets()[0] {
            0..=127 => &[255, 0, 0, 0],
            128..=191 => &[255, 255, 0, 0],
            _ => &[255, 255, 255, 0],
        },
        IpAddr::V6(_) => &[],
    };
    let display = if mask.is_empty() {
        "<nil>".to_owned()
    } else {
        mask.iter().map(|byte| format!("{byte:02x}")).collect()
    };
    let value = GoValue::new("net.IPMask", display.clone())
        .basic(byte_list(mask))
        .stringer();
    let value = if mask.is_empty() { value.nil() } else { value };
    value.fields(move |name| match name {
        "String" => Some(Ok(text(display.as_str()))),
        "Size" => method_error(
            "invalid function signature for Size: second return value should be error; is int",
        ),
        _ => None,
    })
}

fn raw_net_addr(network: Network, address: &Address, port: u16) -> Value {
    if network == Network::Unix
        && let Address::Unix(name) | Address::Domain(name) = address
    {
        let name = name.clone();
        return GoValue::new("*net.UnixAddr", name.clone())
            .stringer()
            .fields(move |field| {
                Some(Ok(match field {
                    "Name" | "String" => text(name.as_str()),
                    "Net" | "Network" => text("unix"),
                    _ => return None,
                }))
            });
    }
    let ip = match address {
        Address::Ipv4(ip) => IpAddr::V4(*ip),
        Address::Ipv6(ip) => IpAddr::V6(*ip),
        _ => {
            return GoValue::new("<nil>", "<nil>")
                .basic(Value::Nil)
                .fields(|name| method_error(&format!("nil pointer evaluating net.Addr.{name}")));
        }
    };
    let display = SocketAddr::new(ip, port).to_string();
    let name = if network == Network::Tcp {
        "*net.TCPAddr"
    } else {
        "*net.UDPAddr"
    };
    GoValue::new(name, display.clone()).stringer().fields(move |field| Some(Ok(match field {
        "IP" => ip_value(ip, false),
        "Port" => Value::Int(i64::from(port)),
        "Zone" => text(""),
        "Network" => text(network.to_string()),
        "String" => text(display.as_str()),
        "AddrPort" => GoValue::new("netip.AddrPort", display.clone()).stringer()
            .fields(move |name| Some(Ok(match name {
                "Port" => go_port(port, true),
                "String" => text(SocketAddr::new(ip, port).to_string()),
                "IsValid" => Value::Bool(true),
                "Addr" => {
                    GoValue::new("netip.Addr", ip.to_string()).stringer().fields(move |name| Some(Ok(match name {
                        "String" => text(ip.to_string()),
                        "Is4" => Value::Bool(ip.is_ipv4()),
                        "Is4In6" => Value::Bool(matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())),
                        "Is6" => Value::Bool(ip.is_ipv6()),
                        "IsValid" => Value::Bool(true),
                        "Zone" => text(""),
                        "Unmap" => GoValue::new("netip.Addr", ip.to_string()).stringer().into(),
                        _ => return None,
                    })))
                }
                _ => return None,
            }))),
        _ => return None,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_match_go_text_template() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../proxy/http/testdata/header_template.json"
        ))
        .unwrap();
        for case in cases.as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let source = case["source"].as_str().map(|value| value.parse().unwrap());
            let target = case["target"].as_str().unwrap().parse().unwrap();
            let mut headers = Headers::new();
            headers.append("X-Parity", case["template"].as_str().unwrap());
            let result = expand_http_headers(&headers, source.as_ref(), &target);
            if case["error"].as_bool().unwrap_or_default() {
                assert!(result.is_err(), "{name}: {result:?}");
            } else {
                let expanded = result.unwrap_or_else(|error| panic!("{name}: {error}"));
                assert_eq!(expanded.get("X-Parity"), case["value"].as_str(), "{name}");
            }
        }
    }

    #[test]
    fn expands_all_duplicate_entries_in_order_before_header_set() {
        let target = "tcp:example.org:443".parse().unwrap();
        let mut headers = Headers::new();
        headers.append("X-A", "{{.Source.Port}}");
        headers.append("X-B", "{{.Target.Port}}");
        headers.append("x-a", "last");
        let expanded = expand_http_headers(&headers, None, &target).unwrap();
        let pairs: Vec<_> = expanded
            .entries()
            .iter()
            .map(|header| (header.name.as_str(), header.value.as_str()))
            .collect();
        assert_eq!(pairs, [("X-A", "0"), ("X-B", "443"), ("x-a", "last")]);

        headers.append("X-A", "{{.Target.Missing}}");
        headers.append("X-A", "would replace bad value");
        assert!(expand_http_headers(&headers, None, &target).is_err());
    }
}
