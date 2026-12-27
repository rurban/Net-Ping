# Test to make sure object can be instantiated for icmp protocol.
# Root access or a Linux ping socket is required to actually perform icmp testing.

use strict;
use Config;

BEGIN {
  unless (eval "require Socket") {
    print "1..0 \# Skip: no Socket\n";
    exit;
  }
  unless ($Config{d_getpbyname}) {
    print "1..0 \# Skip: no getprotobyname\n";
    exit;
  }
}

use Test::More tests => 8;
BEGIN {use_ok('Net::Ping')};

SKIP: {
  my $p = eval { new Net::Ping "icmp" };
  # no root, or no CAP_NET_RAW and no ping_group_range in a container
  skip "no icmp socket: $@", 1
    if $@ =~ /icmp ping requires root privilege|icmp socket error/;
  isa_ok($p, 'Net::Ping', 'object can be instantiated for icmp protocol');
}

# message_type() only looks at the object, so test it without the socket
# that new() needs.
{
  my $p = bless { proto => "icmp" }, "Net::Ping";
  for my $type (qw(echo timestamp TimeStamp)) {
    is(eval { $p->message_type($type) }, lc $type,
       "message type $type accepted");
  }
  for my $type (qw(echoes no_timestamp echo_timestamp)) {
    eval { $p->message_type($type) };
    like($@, qr{'$type' not supported}, "message type $type rejected");
  }
}
