An eBPF-based RFC 7915 (Stateless IP/ICMP Translation) implementation.

This utility creates a virtual network device that translates all packets sent to it according to RFC 7915 before returning the translated packet through the same device.

## Usage
nkxlat [OPTIONS] \<NAME\> \<PREFIX\>

## Arguments
### \<NAME\>
Name of virtual network device to create

### \<PREFIX\>
IPv4-embedded IPv6 address prefix as defined by RFC 6052 section 2

## Options
### -f, --foreground
Don't daemonize

### -v, --veth
Use veth even if netkit is supported by the kernel

### -u, --untranslatable-v4 \<UNTRANSLATABLE_V4\>
IPv4 source address to map non-IPv4-translatable source addresses to when translating ICMPv6 error messages

[default: 192.0.0.8]

### -m, --mtu \<MTU\>
Lowest IPv6 MTU as defined by RFC 7915 section 4.1

[default: 1280]

# Stateful NAT64 example

While this implementation does not provide a stateful NAT64, it can be combined with Linux's own stateful NAT44 and NAT66 to achieve a similar effect:

```sh
nkxlat nkxlat0 64:ff9b::/96
ip link set nkxlat0 up

ip route add 64:ff9b::/96 dev nkxlat0
ip route add 192.168.64.0/24 dev nkxlat0
# Prevent routing loops
ip route replace unreachable 64:ff9b::192.168.64.0/120 dev nkxlat0

nft -f - <<EOF
destroy table inet nkxlat0

table inet nkxlat0 {
    chain srcnat {
        type nat hook postrouting priority srcnat

        oifname nkxlat0 ip6 saddr != 64:ff9b::/96 snat ip6 to 64:ff9b::192.168.64.2-64:ff9b::192.168.64.254 persistent
        oifname != nkxlat0 ip saddr 192.168.64.0/24 masquerade
    }
}
EOF

sysctl -wq net.ipv4.ip_forward=1
sysctl -wq net.ipv6.conf.all.forwarding=1

# Check connectivity
ping 64:ff9b::8.8.8.8
```

# Credits

The eBPF packet translation logic is derived from [NetworkManager's eBPF-based CLAT implementation](https://gitlab.freedesktop.org/NetworkManager/NetworkManager/-/blob/main/src/core/bpf/clat.bpf.c). The modified version used by this project can be found [here](https://github.com/msizanoen1/NetworkManager/blob/nkxlat/src/core/bpf/clat.bpf.c).
