# VTD Layer

LiberSwap uses Verifiable Timed Disclosure commitments for two purposes:

1. key-share commitments enable unilateral refunds at `T0` and `T`;
2. settlement commitments release the second witness component at `T1`, which
   lets each party complete its swap without further interaction.

The Python reference backend in `reference.py` is clock enforced and dependency
free. The backend stores binding commitment records and enforces that
`force_open` succeeds only after the release time. The public commitment
record is serializable through `messages.py`, so the layer can be exchanged for
any independently implemented verifiable timed-disclosure scheme without
changing the LiberSwap protocol flow.

The native VTD sources are released under `native/` (C++, GMP based): setup,
commit/verify and the puzzle structures needed by `ForceOp` are in
`include/vtd.h`, `include/puzzle.h` and `src/`. The native tree can be built
and tested directly with `make test`.
