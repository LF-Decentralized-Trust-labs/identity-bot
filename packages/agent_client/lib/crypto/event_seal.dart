/// An event seal: a reference to one event in an identity's log, naming the
/// identity, the event's place as lowercase hex, and the event's digest, in
/// that order. The order is part of the event that carries the seal, and a
/// Dart map literal keeps the order it is written in, so this is the one place
/// this package writes one.
///
/// The core writes the same bytes (drivers.EventSeal and drivers.OwnerSeal);
/// both are checked against identity-agent-core/drivers/event-seal-vectors.json.
Map<String, String> eventSeal(String identifier, String sn, String digest) =>
    {'i': identifier, 's': sn, 'd': digest};

/// The seal by which an identity names an owner: an event seal of the owner's
/// inception, whose digest is the owner's self-addressing identifier.
Map<String, String> ownerSeal(String ownerAid) =>
    eventSeal(ownerAid, '0', ownerAid);
