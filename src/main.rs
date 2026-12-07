use std::{
    fs::{File, write},
    io::ErrorKind,
    mem::MaybeUninit,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::{AsFd, AsRawFd},
    ptr::{NonNull, null},
    str::FromStr,
};

use anyhow::Context;
use clap::{Parser, builder::TypedValueParser, value_parser};
use daemonize::Daemonize;
use futures_util::StreamExt;
use libbpf_rs::{
    AsRawLibbpf, TC_INGRESS, TcHookBuilder,
    libbpf_sys::bpf_program__attach_netkit,
    skel::{OpenSkel, SkelBuilder},
};
use rtnetlink::{
    LinkMessageBuilder, LinkUnspec, MulticastGroup, RouteMessageBuilder, new_connection,
    new_multicast_connection,
    packet_core::{NetlinkMessage, NetlinkPayload},
    packet_route::{
        RouteNetlinkMessage,
        link::{
            AfSpecInet6, AfSpecUnspec, In6AddrGenMode, InfoData, InfoKind, InfoNetkit, InfoVeth,
            LinkAttribute, LinkHeader, LinkMessage,
        },
    },
};
use rustix::thread::{LinkNameSpaceType, UnshareFlags, move_into_link_name_space, unshare_unsafe};
use sd_notify::NotifyState;

use crate::nkxlat::NkxlatSkelBuilder;

const IFNAME_SYSTEM_INTERNAL: &str = "nkxlat-system";
const IFNAME_SPLITTER: &str = "nkxlat-splitter";

#[derive(Clone, Copy, Debug)]
struct Pref64 {
    address: Ipv6Addr,
    prefix_length: u32,
}

impl FromStr for Pref64 {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (address_str, prefix_length_str) = s
            .split_once("/")
            .ok_or_else(|| anyhow::format_err!("must be <IPv6 address>/<prefix length>"))?;
        let prefix_length = prefix_length_str.parse().map_err(|e| {
            anyhow::format_err!("invalid prefix length {:?}: {}", prefix_length_str, e)
        })?;
        match prefix_length {
            96 | 64 | 56 | 48 | 40 | 32 => {}
            _ => anyhow::bail!(
                "unsupported prefix length {}, requires one of 96, 64, 56, 48, 40, 32",
                prefix_length
            ),
        }
        Ok(Self {
            address: address_str.parse().map_err(|e| {
                anyhow::format_err!("invalid IPv6 address {:?}: {}", address_str, e)
            })?,
            prefix_length,
        })
    }
}

/// An eBPF-based stateless NAT64 implementation.
#[derive(clap::Parser)]
struct Args {
    /// Name of interface to create.
    ///
    /// IPv6 packets sent to this interface will be translated to IPv4 before
    /// returning through the same interface and vice versa.
    interface: String,
    /// NAT64 prefix to use for translation.
    ///
    /// Packet source and destination addresses will be translated according to
    /// RFC 6052 section 2.3 with the chosen prefix.
    ///
    /// Prefix lengths of 96, 64, 56, 48, 40 and 32 are supported.
    prefix: Pref64,
    /// IPv4 address to use for translating "untranslatable" ICMPv6 error
    /// packets as defined by draft-ietf-v6ops-icmpext-xlat-v6only-source.
    ///
    /// Certain ICMPv6 error packets with a source address outside the NAT64
    /// prefix will have its source address remapped to this value.
    #[arg(long, short, default_value = "192.0.0.8")]
    untranslatable_v4: Ipv4Addr,
    /// Don't daemonize.
    #[arg(long, short)]
    foreground: bool,
    /// Use veth even if netkit is supported by the kernel.
    #[arg(long, short)]
    veth: bool,
    /// Lowest IPv6 MTU as defined by RFC 7915 section 4.1.
    #[arg(long, short, default_value = "1280", value_parser = value_parser!(u32).range(1280..=65535).map(|mtu| mtu - 28))]
    mtu: u32,
}

mod nkxlat {
    include!(concat!(env!("OUT_DIR"), "/nkxlat.skel.rs"));
}

async fn create_interface_pair<T: AsRawFd>(
    ifname: &str,
    ifname_internal: &str,
    handle: &rtnetlink::Handle,
    netns: &T,
    veth: bool,
    mtu: u32,
) -> Result<(), rtnetlink::Error> {
    let message = if veth {
        LinkMessageBuilder::<LinkUnspec>::new_with_info_kind(InfoKind::Veth)
            .name(ifname_internal)
            .arp(false)
            .address(vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x01])
            .mtu(65535)
            .set_info_data(InfoData::Veth(InfoVeth::Peer(
                LinkMessageBuilder::<LinkUnspec>::new()
                    .setns_by_fd(netns.as_raw_fd())
                    .name(ifname)
                    .arp(false)
                    .address(vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x01])
                    .mtu(mtu)
                    .build(),
            )))
            .build()
    } else {
        LinkMessageBuilder::<LinkUnspec>::new_with_info_kind(InfoKind::Netkit)
            .name(ifname_internal)
            .set_info_data(InfoData::Netkit(vec![InfoNetkit::Peer(
                LinkMessageBuilder::<LinkUnspec>::new()
                    .setns_by_fd(netns.as_raw_fd())
                    .name(ifname)
                    .mtu(mtu)
                    .build(),
            )]))
            .build()
    };

    handle.link().add(message).execute().await?;

    Ok(())
}

async fn configure_interface(
    ifname: &str,
    handle: &rtnetlink::Handle,
    up: bool,
    set_addr_gen_mode: bool,
) -> Result<(), rtnetlink::Error> {
    if set_addr_gen_mode {
        handle
            .link()
            .change(
                LinkMessageBuilder::<LinkUnspec>::new()
                    .name(ifname)
                    .append_extra_attribute(LinkAttribute::AfSpecUnspec(vec![AfSpecUnspec::Inet6(
                        vec![AfSpecInet6::AddrGenMode(In6AddrGenMode::None)],
                    )]))
                    .build(),
            )
            .execute()
            .await?;
    }

    if up {
        handle
            .link()
            .change(
                LinkMessageBuilder::<LinkUnspec>::new()
                    .name(ifname)
                    .up()
                    .build(),
            )
            .execute()
            .await?;
    }

    Ok(())
}

async fn name_to_index(ifname: &str, handle: &rtnetlink::Handle) -> Result<u32, rtnetlink::Error> {
    Ok(handle
        .link()
        .get()
        .match_name(ifname)
        .execute()
        .next()
        .await
        .ok_or(rtnetlink::Error::RequestFailed)??
        .header
        .index)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let mut args = Args::parse();

    let mut open_skel = MaybeUninit::uninit();
    let mut skel = NkxlatSkelBuilder::default()
        .open(&mut open_skel)
        .context("unable to open BPF object")?
        .load()
        .context("unable to load BPF object")?;

    let system_netns =
        File::open("/proc/self/ns/net").context("unable to open system network namespace")?;

    let (connection, system_handle, _) =
        new_connection().context("unable to connect to system namespace rtnetlink")?;
    tokio::spawn(connection);

    unsafe {
        unshare_unsafe(UnshareFlags::NEWNET)
            .context("unable to create splitter network namespace")?;
    }

    write("/proc/sys/net/ipv4/ip_forward", "1")
        .context("unable to set splitter sysctl net.ipv4.ip_forward=1")?;
    write("/proc/sys/net/ipv4/conf/all/send_redirects", "0")
        .context("unable to set splitter sysctl net.ipv4.conf.all.send_redirects=0")?;
    write("/proc/sys/net/ipv4/conf/default/send_redirects", "0")
        .context("unable to set splitter sysctl net.ipv4.conf.default.send_redirects=0")?;

    let splitter_netns =
        File::open("/proc/self/ns/net").context("unable to open splitter network namespace")?;

    let (connection, splitter_handle, _) =
        new_connection().context("unable to connect to splitter namespace rtnetlink")?;
    tokio::spawn(connection);

    unsafe {
        unshare_unsafe(UnshareFlags::NEWNET)
            .context("unable to create internal network namespace")?;
    }

    let (connection, handle, _) =
        new_connection().context("unable to connect to internal namespace rtnetlink")?;
    tokio::spawn(connection);

    let (connection, _, mut multicast_receiver) = new_multicast_connection(&[MulticastGroup::Link])
        .context("unable to connect to internal namespace multicast rtnetlink")?;
    tokio::spawn(connection);

    match create_interface_pair(
        &args.interface,
        IFNAME_SYSTEM_INTERNAL,
        &handle,
        &system_netns,
        args.veth,
        1500,
    )
    .await
    {
        Err(rtnetlink::Error::NetlinkError(e))
            if !args.veth && e.to_io().kind() == ErrorKind::Unsupported =>
        {
            args.veth = true;
            create_interface_pair(
                &args.interface,
                IFNAME_SYSTEM_INTERNAL,
                &handle,
                &system_netns,
                args.veth,
                1500,
            )
            .await
            .context("unable to create interface pair")?;
        }
        r => r.context("unable to create interface pair")?,
    }

    let system_ifindex = name_to_index(IFNAME_SYSTEM_INTERNAL, &handle)
        .await
        .context("unable to get internal interface index")?;

    create_interface_pair(
        IFNAME_SPLITTER,
        IFNAME_SPLITTER,
        &handle,
        &splitter_netns,
        args.veth,
        args.mtu,
    )
    .await
    .context("unable to create splitter interface pair")?;

    configure_interface(IFNAME_SPLITTER, &handle, true, true)
        .await
        .context("unable to activate outer splitter interface")?;
    configure_interface(IFNAME_SPLITTER, &splitter_handle, true, false)
        .await
        .context("unable to activate inner splitter interface")?;

    let splitter_ifindex_outer = name_to_index(IFNAME_SPLITTER, &handle)
        .await
        .context("unable to get outer splitter interface index")?;
    let splitter_ifindex_inner = name_to_index(IFNAME_SPLITTER, &splitter_handle)
        .await
        .context("unable to get inner splitter interface index")?;

    splitter_handle
        .route()
        .add(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                .output_interface(splitter_ifindex_inner)
                .build(),
        )
        .execute()
        .await
        .context("unable to configure splitter route")?;

    let bss_data = skel.maps.bss_data.as_mut().unwrap();
    bss_data.config.pref64.in6_u.u6_addr8 = args.prefix.address.octets();
    bss_data.config.pref64_len = args.prefix.prefix_length;
    bss_data.config.untranslatable_v4.s_addr = args.untranslatable_v4.to_bits().to_be();
    bss_data.config.use_redirect_peer = MaybeUninit::new(args.veth);
    bss_data.config.system_ifindex = system_ifindex;
    bss_data.config.splitter_ifindex = splitter_ifindex_outer;
    bss_data.config.splitter_mtu = args.mtu;

    let _bpf_attachment = if args.veth {
        TcHookBuilder::new(skel.progs.nkxlat_peer.as_fd())
            .ifindex(system_ifindex as _)
            .hook(TC_INGRESS)
            .create()
            .context("unable to create qdisc")?
            .attach()
            .context("unable to attach BPF program")?;
        TcHookBuilder::new(skel.progs.nkxlat_peer.as_fd())
            .ifindex(splitter_ifindex_outer as _)
            .hook(TC_INGRESS)
            .create()
            .context("unable to create qdisc")?
            .attach()
            .context("unable to attach BPF program to splitter")?;
        None
    } else {
        Some((
            unsafe {
                libbpf_rs::Link::from_ptr(
                    NonNull::new(bpf_program__attach_netkit(
                        skel.progs.nkxlat_peer.as_libbpf_object().as_ptr(),
                        system_ifindex as _,
                        null(),
                    ))
                    .ok_or_else(|| anyhow::format_err!("unable to attach BPF program"))?,
                )
            },
            unsafe {
                libbpf_rs::Link::from_ptr(
                    NonNull::new(bpf_program__attach_netkit(
                        skel.progs.nkxlat_peer.as_libbpf_object().as_ptr(),
                        splitter_ifindex_outer as _,
                        null(),
                    ))
                    .ok_or_else(|| {
                        anyhow::format_err!("unable to attach BPF program to splitter")
                    })?,
                )
            },
        ))
    };

    configure_interface(&args.interface, &system_handle, false, true)
        .await
        .context("unable to configure system interface")?;
    configure_interface(IFNAME_SYSTEM_INTERNAL, &handle, true, true)
        .await
        .context("unable to activate internal interface")?;

    if args.foreground {
        let nkxlat_netns =
            File::open("/proc/self/ns/net").context("unable to open internal network namespace")?;

        move_into_link_name_space(system_netns.as_fd(), Some(LinkNameSpaceType::Network))
            .context("unable to switch to system network namespace")?;

        sd_notify::notify(&[NotifyState::Ready]).context("unable to notify service manager")?;

        move_into_link_name_space(nkxlat_netns.as_fd(), Some(LinkNameSpaceType::Network))
            .context("unable to switch to internal network namespace")?;
    } else {
        Daemonize::new().start().context("unable to daemonize")?;
    }

    drop((system_netns, system_handle, splitter_handle, handle, skel));

    loop {
        if let (
            NetlinkMessage {
                payload:
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(LinkMessage {
                        header: LinkHeader { index, .. },
                        ..
                    })),
                ..
            },
            _,
        ) = multicast_receiver
            .recv()
            .await
            .context("unable to read multicast message")?
            && index == system_ifindex
        {
            break;
        }
    }

    Ok(())
}
