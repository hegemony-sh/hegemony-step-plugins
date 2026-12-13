# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

# The network-step integration tests' target: one throwaway container that is a
# router and a server at once. Built and run only by
# scripts/run_device_integration.py, never published.
#
# - FRRouting, whose vtysh is an IOS-like CLI: the "admin" user logs in to it, so
#   the netcli steps drive a real network CLI (prompts, paging, config mode)
#   through netmiko and scrapli.
# - OpenSSH: "admin" gets vtysh, "ops" gets bash (shell steps, the asyncssh
#   transport, Ansible).
# - net-snmp's snmpd, nginx serving TLS with a certificate made for the run, a
#   plain HTTP server for file downloads, Dante as an authenticated SOCKS5
#   proxy, and dnsmasq answering for netlab.test, for the probes.
#
# The passwords, the SNMP secrets and the certificate come from the run (see
# netlab-start), so nothing secret is baked into the image.
FROM quay.io/frrouting/frr:10.5.0@sha256:fc7f887ab4d8da06f481a4f8d59afded88b3c5823f03610a7e808f7eba45eeea

RUN apk add --no-cache openssh-server net-snmp nginx dante-server dnsmasq curl python3 \
    && adduser -D -s /usr/bin/vtysh admin \
    && addgroup admin frrvty \
    && addgroup admin frr \
    && adduser -D -s /bin/bash ops \
    && mkdir -p /srv/www /run/nginx

COPY sshd_config /etc/ssh/sshd_config
COPY nginx.conf /etc/nginx/nginx.conf
COPY sockd.conf /etc/sockd.conf
COPY dnsmasq.conf /etc/dnsmasq.d/netlab.conf
COPY frr.conf vtysh.conf /etc/frr/
COPY --chmod=0755 netlab-start /usr/local/bin/netlab-start

EXPOSE 22 53/udp 161/udp 1080 8080 8443
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/netlab-start"]
