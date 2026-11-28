use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Destination {
    pub address: Address,
    pub port: u16,
    pub network: Network,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Destination {
    pub fn tcp(address: Address, port: u16) -> Self {
        Self {
            address,
            port,
            network: Network::Tcp,
        }
    }

    pub fn udp(address: Address, port: u16) -> Self {
        Self {
            address,
            port,
            network: Network::Udp,
        }
    }

    pub fn host_string(&self) -> String {
        match &self.address {
            Address::Ipv4(ip) => ip.to_string(),
            Address::Ipv6(ip) => ip.to_string(),
            Address::Domain(d) => d.clone(),
        }
    }

    pub fn as_socket_addr(&self) -> Option<SocketAddr> {
        match &self.address {
            Address::Ipv4(ip) => Some(SocketAddr::new(IpAddr::V4(*ip), self.port)),
            Address::Ipv6(ip) => Some(SocketAddr::new(IpAddr::V6(*ip), self.port)),
            Address::Domain(_) => None,
        }
    }

    pub fn to_connect_string(&self) -> String {
        match &self.address {
            Address::Ipv4(ip) => format!("{ip}:{}", self.port),
            Address::Ipv6(ip) => format!("[{ip}]:{}", self.port),
            Address::Domain(d) => format!("{d}:{}", self.port),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Ipv4(ip) => write!(f, "{ip}"),
            Address::Ipv6(ip) => write!(f, "[{ip}]"),
            Address::Domain(d) => write!(f, "{d}"),
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proto = match self.network {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        };
        write!(f, "{proto}:{}:{}", self.address, self.port)
    }
}
