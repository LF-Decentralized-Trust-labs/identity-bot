/// Whether [url] names this device itself: localhost, 127.0.0.1 or ::1.
///
/// Deliberately strict: anything that is not plainly a loopback address is
/// treated as remote, and so is anything that does not parse. Dart's [Uri]
/// lower-cases the host and drops the brackets of an IPv6 address, so
/// `http://LOCALHOST` and `http://[::1]` are both this device.
///
/// The root-seed handoff and an adoption link both ask here, so they cannot
/// come to disagree on what "this device" means. The one check that does not
/// is the local owner's proof of the core (TheOwnerAtThisComputer), which
/// takes the two IP literals only and never the name localhost, on purpose: a
/// name can resolve to either listener.
bool isALoopbackAddress(String url) {
  final uri = Uri.tryParse(url);
  if (uri == null) return false;
  final host = uri.host.toLowerCase();
  return host == 'localhost' || host == '127.0.0.1' || host == '::1';
}
