# Changes

## 0.1.1

- **Region of a new node.** A new node now chooses which part of the key space it stores after its first successful lookup, as MSH-038 requires. Version 0.1.0 always took the whole key space, however large the network was. Until the choice, the node record states no region.
- A node that already ran with 0.1.0 keeps the region that it has. Set it up anew if it should choose.
- An unlisted node chooses its region too.
- `init` refuses a data folder whose path is too long for the control socket. In 0.1.0, `init` accepted it and `run` stopped with `bind: invalid argument`.

## 0.1.0

- First public version.
