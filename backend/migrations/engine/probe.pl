use strict;
use warnings;
my ($file, $pos, $position) = @ARGV;
$pos = 0 unless defined $pos && $pos =~ /^\d+$/;
$position = 0 unless defined $position && $position =~ /^\d+$/;
my $size = -s $file;
$size = 0 unless defined $size;
my ($capacity, $grain, $eos) = (0, 128, 0);
my $fh;
if ($size >= 512 && open($fh, '<:raw', $file)) {
  my $hdr = '';
  if (sysread($fh, $hdr, 512) == 512 && substr($hdr, 0, 4) eq 'KDMV') {
    my $cap = unpack('Q<', substr($hdr, 12, 8));
    my $gs = unpack('Q<', substr($hdr, 20, 8));
    my $overhead = unpack('Q<', substr($hdr, 64, 8));
    if ($cap > 0 && $gs > 0) {
      $capacity = $cap * 512;
      $grain = $gs;
      my $start = $overhead * 512;
      $pos = $start if $pos < $start;
      while ($pos + 16 <= $size) {
        my $m = '';
        last unless sysseek($fh, $pos, 0);
        last unless sysread($fh, $m, 16) == 16;
        my ($val, $len, $type) = unpack('Q< L< L<', $m);
        if ($len > 0) {
          my $next = $pos + int(($len + 12 + 511) / 512) * 512;
          last if $next > $size;
          my $end = ($val + $grain) * 512;
          $end = $capacity if $end > $capacity;
          $position = $end if $end > $position;
          $pos = $next;
        } elsif ($type == 0) {
          # Stay on the marker: a later call resuming from here must see it too.
          $eos = 1;
          last;
        } else {
          my $next = $pos + 512 + $val * 512;
          last if $next > $size;
          $pos = $next;
        }
      }
    }
  }
  close($fh);
}
printf("size=%d pos=%d position=%d capacity=%d eos=%d\n", $size, $pos, $position, $capacity, $eos);
