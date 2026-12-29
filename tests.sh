#!/bin/sh

set -e

export PATH=.:$PATH

if [ -z "$USE_VALGRIND" ]; then
	USE_VALGRIND=no
fi
if [ -z "$DBG_DELAY" ]; then
	DBG_DELAY=0
fi
if [ -d testdata ]; then
	rm -rf testdata
fi
mkdir -p testdata
basedir=`realpath testdata`
server_basedir="$basedir/server"
client_basedir="$basedir/client"
if [ -z "$MDRD" ]; then
	MDRD=$(realpath mdrd)
fi

MDRFSERVE=$(realpath mdrfserve)

# Run against the registry in the build tree rather than whatever happens
# to be installed in /etc.
MDR_SPEC=$(realpath mdr.spec)

uid=`whoami`

fail()
{
	echo "$(basename $0): $@" >&2
	exit 1
}

cleanup()
{
	[ -f $server_basedir/mdrd.pid ] && \
		kill `cat $server_basedir/mdrd.pid`
}

trap cleanup TERM INT EXIT

mkdir -p $basedir/ca/certs
echo "01" > $basedir/ca/serial
touch $basedir/ca/index.txt
mkdir -p $basedir/server

cp mdrd_ssl.cnf $basedir/
cd $basedir

DOMAIN=overnet.ca
ORG=Overnet
openssl req -x509 -nodes -config mdrd_ssl.cnf -newkey ec \
	-pkeyopt ec_paramgen_curve:prime256v1 \
	-keyout ca/key.pem \
	-out ca/root.pem -outform PEM -days 3650 \
	-extensions root_ext \
	-subj "/emailAddress=cert@$DOMAIN/O=$ORG/CN=$ORG CA" \
	-addext "subjectAltName = DNS:localhost"

mkdir -p client
openssl req -nodes -config mdrd_ssl.cnf -newkey ec \
	-pkeyopt ec_paramgen_curve:prime256v1 \
	-keyout client/key.pem -keyform PEM \
	-out client/req.pem -outform PEM \
	-subj "/O=$ORG/CN=client.$DOMAIN" \
	-addext "subjectAltName = DNS:client.$DOMAIN"
yes | openssl ca -config mdrd_ssl.cnf -in client/req.pem -out client/cert.pem
openssl ca -config mdrd_ssl.cnf -gencrl -out ca/root.crl

#
# Server setup
#

cd ..
cat << EOF > $server_basedir/mdrd.conf
uid = $uid
gid = $uid
enable_coredumps = true
ca_file = "$basedir/ca/root.pem"
cert_file = "$basedir/ca/root.pem"
crl_file = "$basedir/ca/root.crl"
key_file = "$basedir/ca/key.pem"
monitor_ssl_files = true
crl_scan_interval_sec = 10
port = 9792
listen_backlog = 1024

prefork = 1
pid_file = "$server_basedir/mdrd.pid"
counters_sock = "$server_basedir/counters.sock"

max_clients = 10000
max_conn_per_ip = 25
max_recv_queue_size = 131072
max_send_queue_size = 131072
max_client_msg_size = 16384
max_backend_msg_size = 16384
use_rcv_lowat = true
so_debug = false
rcvbuf = 0
sndbuf = 0
socket_timeout_min = 3
socket_timeout_max = 300
socket_nodelay = true
max_cert_size = 4096
dbg_delay_to_backend_seconds = $DBG_DELAY

allowed_mdr_domains = [ 0x00000002 ]

spec_paths = [ "$MDR_SPEC" ]

EOF

if [ -x /usr/bin/valgrind -a "$USE_VALGRIND" = "yes" ]; then
	cat << EOF >> $server_basedir/mdrd.conf
backend_argv = [
	"/usr/bin/valgrind"
	"--log-file=$server_basedir/valgrind.%p.out"
	"--keep-stacktraces=alloc-and-free"
	"--leak-check=full"
	"--track-origins=yes"
	"--show-leak-kinds=definite,possible,indirect"
	"-s"
	"$(realpath mdrd_backend_fileserve)"
	"-r"
	"$MDR_SPEC"
	"$basedir/ca/root.pem"
	"$basedir/ca/root.crl"
]
EOF
else
	cat << EOF >> $server_basedir/mdrd.conf
backend_argv = [
	"$(realpath mdrd_backend_fileserve)"
	"-r"
	"$MDR_SPEC"
	"$basedir/ca/root.pem"
	"$basedir/ca/root.crl"
]
EOF
fi

cat << EOF >> $server_basedir/mdrd.conf
backend_uid = $uid
backend_gid = $uid
backend_promises = "stdio rpath wpath cpath flock error"
backend_unveils = [
	"x=$(realpath mdrd_backend_fileserve)"
	"r=$basedir/ca/root.pem"
	"r=$basedir/ca/root.crl"
	"rwc=$server_basedir"
]
EOF

ulimit -c unlimited
cd $server_basedir
dd if=/dev/urandom of=data bs=1k count=100000
$MDRD -c $server_basedir/mdrd.conf
for i in 1 2 3 4 5; do
	nc -vz localhost 9792 >/dev/null 2>&1 && break
	sleep 1
done
echo "* mdrd running with pid `cat $server_basedir/mdrd.pid`"

cd $client_basedir
echo "* running GET on mdrfserve"
$MDRFSERVE -D 50 -r $MDR_SPEC -k key.pem -c cert.pem -C ../ca/root.pem \
	localhost:data data
diff data $server_basedir/data

dd if=/dev/urandom of=data2 bs=1k count=10000
echo "* running PUT on mdrfserve"
$MDRFSERVE -r $MDR_SPEC -k key.pem -c cert.pem -C ../ca/root.pem \
	data2 localhost:data2
diff data2 $server_basedir/data2


echo "* running concurrent GET on mdrfserve"
for i in 1 2 3 4; do
	$MDRFSERVE -D 50 -r $MDR_SPEC -k key.pem -c cert.pem -C ../ca/root.pem \
		localhost:data "data-${i}" &
done
wait
for i in 1 2 3 4; do
	diff "data-${i}" $server_basedir/data
done

# Sizes around framing edges: empty file, the 1-byte vs 8-byte length
# prefix (127/128), the 12288-byte GET chunk, the 16356-byte maximum PUT
# chunk (16384 minus a 20-byte header and 8-byte prefix) and multi-chunk
# sizes that don't divide evenly.
echo "* running PUT/GET round trips of varying sizes on mdrfserve"
for sz in 0 1 127 128 12288 12289 16356 16357 16384 100001 3000007; do
	if [ "$sz" -eq 0 ]; then
		: > "sz-${sz}"
	else
		openssl rand "$sz" > "sz-${sz}"
	fi
	$MDRFSERVE -r $MDR_SPEC -k key.pem -c cert.pem -C ../ca/root.pem \
		"sz-${sz}" "localhost:sz-${sz}"
	cmp "sz-${sz}" "$server_basedir/sz-${sz}"
	$MDRFSERVE -r $MDR_SPEC -k key.pem -c cert.pem -C ../ca/root.pem \
		"localhost:sz-${sz}" "sz-${sz}.back"
	cmp "sz-${sz}" "sz-${sz}.back"
done
