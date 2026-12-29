# netatop-bpf
## Introduction
The Linux kernel does not maintain counters for the number of network accesses issued per process. As a consequence, it is not possible to analyze which process causes most load in case that atop shows a high utilization on one of your network interfaces.(For performance reasons, threads are not counted.)

The optional netatop-bpf can be loaded to gather statistics about the TCP and UDP packets that have been transmitted/received per process. As soon as atop discovers that netatop-bpf is active, it shows the columns SNET and RNET in the generic screen for the number of transmitted and received packets per process. When the 'n' key is pressed, it shows detailed counters about the number packets transmitted/received via TCP and UDP, the average sizes of these packets, and the total bandwidth consumed for input and output per process/thread.

The bpf program hooks the transport layer of the network Protocol Stack to count information in the map when sending and receiving data packets. The hook function is the tracepoint merged in kernel 6.3. When a network event occurs and it is TCP/UDP protocol, it will reach the function processing of the transport layer, and the function registered on the hook point will be triggered. The main function is to maintain statistics on the network traffic of per process in the map. 
  - Kernel (>= 6.3) merged tracepoint:
    - tracepoint/sock/sock_send_length
    - tracepoint/sock/sock_recv_length

What is counted: these tracepoints fire once per successful `sendmsg()`/`recvmsg()` call on an IPv4/IPv6 TCP or UDP socket, so the "packets" counters are numbers of calls, and the byte counters are the bytes those calls returned. Failed calls and `MSG_PEEK` reads are not counted. Data moved without going through `sendmsg`/`recvmsg`, such as `sendfile()` and `splice()`, is not counted either.

Netatop runs normally and it has two functions. One is responsible for loading the bpf program to the kernel and communicating with the bpf program through the bpf map; the other is to communicate with atop through the Unix Domain Socket.

Atop send to netatop every interval(default 10s), netatop recv from atop and then traverses the bpf map sending all process information to atop, atop uses the hash table to store the information of all processes, and then traverses the /proc file (exits the process) to obtain the pid of the process and find the hashmap.

### Using it with atop
atop only connects to netatop-bpf when it is started with `-K`:
- interactively: `sudo atop -K`, then press `n` for the network view;
- atop's logging service: add `-K` to its options, e.g. on Debian/Ubuntu set `LOGOPTS="-K"` in `/etc/default/atop` and restart `atop.service`.

The socket `/var/run/netatop-bpf-socket` is only accessible to root (mode 0600), because the counters show the network activity of every process on the system. atop connects to it with root privileges, so it has to run as root (or be installed setuid root) to show the network columns.

The BPF program is attached while at least one client is connected, so counting starts when atop connects: with the logging service running with `-K`, that is all the time.

## Building
netatop supports kernel version >= 6.3
### Install Dependencies
You will need make, clang (at least v11 or later), llvm (for `llvm-strip`), libelf and zlib, package names may vary across distros.

On Debian/Ubuntu, you need:
```
$ apt install make clang llvm libelf-dev zlib1g-dev pkg-config
```
### Getting the source code
Download the git repository and check out submodules:
```
git clone --recurse-submodules git@github.com:bytedance/netatop-bpf.git
```

C Examples
Makefile build:
```
$ cd netatop-bpf
$ git submodule update --init --recursive       # check out libbpf
$ make
$ make install
```

### Cross-compiling
The binary links to glibc, libelf and zlib dynamically, so build it in a container of the target's distribution release (a newer glibc at build time would not run on the target). Example for a Debian 13 (trixie) arm64 machine, run from the top of the repository on any machine with Docker:
```sh
mkdir -p build/arm64
docker run --rm -e HOST_ID="$(id -u):$(id -g)" \
    -v "$PWD":/src:ro,z -v "$PWD/build/arm64":/out:z debian:trixie sh -euc '
  dpkg --add-architecture arm64
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      make clang llvm gcc libc6-dev libelf-dev zlib1g-dev pkg-config \
      crossbuild-essential-arm64 libelf-dev:arm64 zlib1g-dev:arm64 >/dev/null
  mkdir /build
  (cd /src && tar --exclude=./.output --exclude=./netatop --exclude=./build -cf - .) |
      tar -xf - -C /build
  cd /build
  make "$PWD/.output/bpftool/bootstrap/bpftool" >/dev/null    # runs on the build machine
  make -j"$(nproc)" ARCH=arm64 CC=aarch64-linux-gnu-gcc AR=aarch64-linux-gnu-ar \
       PKG_CONFIG=aarch64-linux-gnu-pkg-config
  cp netatop netatop-bpf.service /out/
  chown -R "$HOST_ID" /out'
```
`ARCH` selects the kernel headers in `vmlinux/` (`arm64`, `x86`); for another release or architecture, change the image and the `arm64`/`aarch64-linux-gnu` names. Then install on the target:
```sh
scp build/arm64/netatop build/arm64/netatop-bpf.service target:/tmp/
ssh -t target 'sudo install -m 0711 /tmp/netatop /usr/sbin/netatop &&
               sudo install -m 0644 /tmp/netatop-bpf.service /etc/systemd/system/ &&
               sudo systemctl daemon-reload && sudo systemctl enable --now netatop-bpf'
```

## Testing
`tests/live_test.py` checks the daemon end to end on a real kernel: the tracepoint layout, the socket permissions, the protocol, exact counters for known TCP/UDP (IPv4 and IPv6) traffic, calls that must not be counted (failed, `EAGAIN`, `EOF`, `MSG_PEEK`, Unix sockets), robustness against misbehaving clients, the single-instance check, and that `atop -K` shows the same counters. It needs root and only Python 3.

On a development machine with Docker (rootful; membership of the `docker` group is enough):
```sh
tests/run-in-docker.sh
```
This builds netatop in a Debian 13 container, starts its own daemon and runs every test against it, including the ones that need to control the daemon (detach when the last client leaves, SIGTERM/SIGKILL handling, purging of exited processes) and `--heavy` (a client that never reads, with a reply larger than the socket buffer). The container is privileged and shares the host's PIDs: the BPF program is loaded into the host kernel while the tests run.

On a machine where netatop-bpf is installed and running:
```sh
sudo python3 tests/live_test.py                 # leaves the daemon running
sudo python3 tests/live_test.py --disruptive    # also kills, stops and starts the systemd unit
```
There, the client whose requests purge exited processes is atop's (the first one to connect), so that check is reported as INFO rather than PASS/FAIL. The script also warns when atop's logging daemon runs without `-K`.
