Two profiles as the core wrote them before a profile was called by its id.

They were written by that core's own `lockgate` and `secureenclave` code, with
the test wrapper of `secureenclave/seedwraptest` (which protects nothing) and
fixed test values, so they hold no secret of anybody's. Each was a profile kept
at `profiles/<id>/data`, and so was called `data`.

- `ann`: logged in, no identity secret.
- `dee`: logged out, identity secret `first-secret`.

Each holds a 64-byte root seed, both recovery phrases and a credential key.
Each file that ends in `.key` in a data directory ends in `.key.fixture` here.
They are read by `TestProfilesAnEarlierCoreWroteOpenAndMove`, which copies them
and never writes here.
