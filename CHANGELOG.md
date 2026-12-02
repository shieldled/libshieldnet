# Changelog

All notable changes to **libshieldnet** are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-02

This release changes the API and the ABI in ways that need changes in callers, although
its number is a minor one. Read "Upgrading from 1.0.0" first.

### Upgrading from 1.0.0

Each item below is incompatible with 1.0.0; the sections after it give the details.

- **ABI.** Rebuild everything that includes the headers: `sn_device` (1864 to 3280 bytes on
  x86-64), `sn_agent` (1648 to 240), `sn_client` (1928 to 1936) and `shieldnet_io_t` (40 to
  48) changed size, and on 32-bit x86 `sn_sender` and `sn_client` are aligned to 8, not 4.
- **Removed headers.** `kcp_server_policy.h` and `mode_ownership_policy.h`.
- **`sn_device_locks_init`** returns 0 or -1 instead of nothing; check it. After a -1 the
  device admits nobody and `sn_device_start_tick` refuses.
- **`sn_device_start_tick`** returns -1 while a tick is running, where it started a second
  one, and after `sn_device_locks_init` failed.
- **`sn_agent_step`** ends a partly read message with -1 `SN_MID_FRAME_BUDGET_MS` (10 s)
  after its first octet whatever its timeout; with a timeout of -1 it waited without a limit.
- **`sn_agent_step` needs its own thread.** It must not run on the thread that calls
  `sn_handle_envelope`; 1.0.0's `shieldnet_io.h` allowed that with a non-zero timeout. On one
  thread a message that spans datagrams ends the session when the budget is spent.
- **`sn_primary_recv` and `sn_primary_recv_gen`** return a segment longer than `cap` in
  pieces; they returned 0, as if nothing were ready, and left it unread.
- **`sn_client_set_app_buffers`** returns `SN_CLIENT_ERR` for a `carry_size` below
  `SN_CLIENT_CARRY_MIN(raw_size)` (1903 for a `raw_size` of 528 at the default `SN_WIRE_MTU`),
  where it returned `SN_CLIENT_OK` and left the app layer off.
- **`sn_client_set_send` and `sn_client_set_on_msg`** take effect in a session too; they
  took effect only from the next take-control.
- **`sn_client_send_app_padded` and `sn_app_seal_padded`** send a message unpadded when its
  size class does not fit the client's `raw` or `enc` buffer, where they refused it.
- **`sn_client_take_control_app_padded`** pads a first message of 64 octets or fewer to class
  64 and sends a longer one unpadded, where it padded it to a larger class.
- **`sled_decode_geometry`** accepts a DEVICE_INFO without `pixel` that has one or two of
  `strips`, `leds` and `bpp`, and reports a missing one as 0; it refused it.
- **`sn_app_seal_compressed`** refuses a block that is not shorter than the body.
- **`shieldnet_io_t`** has a new member, `write_frame`, which `protocol_write_message` calls
  whenever it is not NULL. An adapter that does not zero-initialise its table must set it (to
  NULL or a function); one that replaces `write` in `sn_primary_io()`'s table must also
  replace `write_frame` or set it to NULL.
- **Binding an agent.** Zero an `sn_agent` before its first `sn_agent_init`. When told of a
  promotion, first check `sn_device_session_active(dev, ag->io_st.gen)`: if the agent's session
  is still the current one, neither end nor bind it. Binding regardless ends the session of a
  client that took control while the agent was binding to the one before.
- **`sn_client_init`** wipes the PSK in the client's copy of its configuration (`cfg.psk`)
  once `k_dev` is derived; keep your own copy if you need it again.
- **Command core.** A GET_STATUS or GET_DEVICE_INFO whose response was not sent is
  acknowledged `ERR_INVALID_ARG`, not `OK`; an extension's `handle` must do the same. Without
  a `set_mode` op, `SET_MODE` is `OK` only for the mode the device is in.
- **`SN_KCP_DEAD_LINK`** defaults to 96 retransmissions of a segment, not 20, before a device
  stops sending to a silent client (about 131 to 140 s at the default tuning; see Fixed).
- **`SN_FINISH_PHASE_MS` 0** is a compile error.
- **`add_subdirectory`.** A project that adds the library this way no longer gets the targets
  `shieldnet_link_check`, `shieldnet_client_link_check` and `sn_encoders`.
- **Programs built on the examples' loops** (`led_client`, `sn_client_host`, `led_device`) need
  the same changes as those: read every datagram received before the tick, handle a socket's
  ICMP error as described in `sn_client.h`, set path MTU discovery to probe on Linux, and bind
  the agent as described above.

### Added

- A pushed tag `vX.Y.Z` publishes a GitHub Release, with that version's section of this file
  as the notes and the SBOM attached as `libshieldnet-X.Y.Z.cdx.json`; its build provenance
  is attested (`gh attestation verify`, see SECURITY.md).
- `sn_client_set_peer_bound` tells a client the largest message the device reads (in sled,
  the `envelope` of DEVICE_INFO). Until the session ends, a message above it is refused
  before anything is queued, and padding uses only a class that fits. Not set, sends work
  as before. A field was added to `sn_client`: rebuild every file that includes `sn_client.h`.
- `SN_CLIENT_CARRY_MIN(raw_size)`, the smallest `carry` buffer of a client.

### Changed

- `sn_client_set_app_buffers` refuses a `carry_size` below `SN_CLIENT_CARRY_MIN(raw_size)`
  with `SN_CLIENT_ERR`: 1903 bytes for a `raw_size` of 528 at the default `SN_WIRE_MTU`. Before,
  548 was documented and accepted, and a smaller one returned `SN_CLIENT_OK` with the app
  layer off. A client with a smaller buffer must enlarge it; one that ignores the return
  value finds `sn_client_take_control_app` refused.
- CMake 3.13 or newer is required, as the build already did (`target_link_directories`,
  `cmake -S`); the documentation and the `CMakeLists.txt` said 3.10.
- `sled_decode_geometry` accepts a DEVICE_INFO without `pixel` that has one or two of `strips`,
  `leds` and `bpp`, as goshieldnet does; it refused it. Each one present is checked and a missing
  one is 0 in `sled_geometry_t`, so a caller that tested one of them for 0 now has to test each
  one it uses. Where `bpp` is missing, `strips` x `leds` x 4 can exceed 32 bits. With `pixel`
  nothing changes, and the encoder still sends all three or none. The example `led_client` ends
  at a device without `pixel`.
- Documentation: the stack the calls need, the compressed send's 17 kB above all (README,
  Stack use); that `sn_agent_step` needs a thread other than the one that calls
  `sn_handle_envelope`; every overridable constant, what `emit_event` and
  `max_payload` mean for a device, and the processing time of FINISH, which
  `sn_client_bench` now measures, as it does the client's ADMIT alone.

### Removed

- **Incompatible:** the headers `kcp_server_policy.h` and `mode_ownership_policy.h`. Nothing in
  this library used them; they are the firmware's own policy. A program that includes one keeps
  a copy of its own.

### Fixed

- `led_client`, `sn_client_host` and the loop in `sn_client.h` read every datagram already
  received before they tick (transport 10.3 rule 4). Reading one a turn, a client that was not
  scheduled for longer than a phase could fail an attempt whose reply had arrived. A program
  built on that loop needs the same change.
- `sn_client_set_send` and `sn_client_set_on_msg` take effect in a session too; before, only
  from the next take-control on.
- `sn_client.h` says that `sn_client_init` must not be called on a client that has not been
  freed, and that a device cannot read the first message of the raw `sn_client_take_control`
  (its comment required a sealed frame that the caller cannot build).
- `sn_client_take_control_app_padded` pads a first message to class 64 only; one longer than
  64 bytes, which sled 3.6 does not allow, goes out unpadded instead of padded to a class
  the device may not be able to read.
- `sn_client_send_app_padded` and `sn_app_seal_padded` send a message unpadded when its size
  class does not fit the client's `raw` or `enc` buffer, instead of refusing it (message
  layer 6.2 item 2). `sn_client.h` now says what `raw` must hold for sending.
- A client with the documented minimum `carry` buffer no longer loses a healthy session
  (`SN_CLIENT_END_DESYNC`) when the device sends several replies together (see Changed).
- The example `led_client` and the host tool `sn_client_host` no longer busy-poll after an
  ICMP error such as port unreachable, and no longer lose the datagram whose send reports
  one. A program built on their event loop or send sink needs the same two changes;
  `sn_client.h` and the README now describe them instead of only saying to ignore the error.
- A session whose KCP MTU cannot be set for lack of memory is no longer started: the
  promotion or `sn_client_session_init` fails as it does when KCP cannot be created. Both
  roles also refuse to seal a datagram longer than `SN_WIRE_MTU` allows.
- On Linux the example programs and the host tools set path MTU discovery to probe, so an
  ICMP message does not lower the path MTU and have their datagrams fragmented (transport
  9.4 item 4).
  A program that opens its own socket needs the same option; the README's ICMP item says so.
- A session's list of pending KCP acknowledgements no longer grows with the copies of a segment
  that arrive between two flushes: it holds one entry per segment and at most `rcv_wnd`.
- A client no longer keeps the PSK: `sn_client_init` wipes its copy once `k_dev` is derived, which
  is all a later take-control uses. It also wipes the buffer a session datagram is opened in.
- An agent bound again to the same session (`sn_agent_init`) keeps refusing the message numbers the
  session has already taken (message layer 5.2) instead of starting from 0.
- The example programs' local-prefix table (`ex_local_prefixes`) holds every IPv4 address of the
  host; it stopped at 32 without an error, so the source checks did not cover the rest.
- When every pending slot is held, the record evicted is the one installed first (transport 9.3
  item 3) also where several were installed in the same millisecond.
- A device's response is queued whole or refused whole, so a send queue with room for its
  header and not its body no longer ends the session: `sn_agent_step` returns
  `SN_AGENT_REFUSED` and the session goes on. `shieldnet_io_t` has a new optional member,
  `write_frame`; an adapter that zero-initialises its table needs no change. Code that takes
  `sn_primary_io()`'s table and replaces `write` must also replace `write_frame` or set it to
  NULL: otherwise a frame with a body bypasses its `write`.
- A GET_STATUS or GET_DEVICE_INFO whose typed response could not be sent is acknowledged with
  `ERR_INVALID_ARG` instead of `OK`. An extension's `handle` must do the same for its own
  typed responses (`shieldnet_device.h`).
- KCP's backoff of an unacknowledged segment stops at 1.5 s, or at the link's own
  retransmission timeout when that is more. After a link outage a device's replies could stay
  stalled for up to about half of the outage's length; now for about 1.5 s and a round trip,
  or, where the link's timeout has grown past 1.5 s, for about that timeout.
- A device retransmits a segment up to 96 times (`SN_KCP_DEAD_LINK`, which a build may define)
  before it stops sending to a silent client, where it was 20. At the default tuning that is
  after about 131 s at a retransmission timeout of 30 ms, and after 136 to 140 s at 110 to
  190 ms, where it took 480 s or more. It costs 96 instead of 20 transmissions of each
  segment in flight. A session that stopped resumes when the client speaks; a client that only
  listens, on a link with a retransmission timeout of about 110 ms or more, now waits until it
  speaks after an outage of about 140 s or more, where it got the reply by itself 16 to 73 s
  after outages of 150 to 300 s. With `nodelay` 2 a device stopped after 3 to 20 s and now
  does after about 70 to 135 s; until then a client that speaks may wait up to about 1.6 s,
  where after a stop it is answered within a round trip. With `nodelay` 0 it stops after about
  140 s.
- `sn_agent_step` ends a partly read message 10 s after its first octet
  (`SN_MID_FRAME_BUDGET_MS`) whatever its timeout. It looked at the budget only after a wait
  for the whole `timeout_ms`, so a long timeout stretched it and -1 removed it.
- Including `sn_client.h`, `sn_device.h`, `sn_client_session.h`, `sn_agent.h` or
  `sn_agent_dispatch.h` no longer redefines `inline` as `always_inline` for the rest of the
  file, which made gcc refuse a recursive or variadic inline function after it.
- The public headers compile with g++ as C++17 and C++20, and `sn_wire.h`, `sn_kdf.h` and
  `sn_source.h` declare their functions with C linkage, so a C++ program also links.
  `sn_sender` is aligned to 8 octets everywhere: with gcc on 32-bit x86 it was 4, so there
  objects built with the 1.0.0 headers do not mix with this version.
- FreeRTOS port: `shieldnet_os_sleep_ms` sleeps for at least the time asked for. It rounded
  down to whole ticks, so at the default 100 Hz `shieldnet_os_sleep_ms(5)` only yielded.
- A project that adds the library with `add_subdirectory` no longer builds and runs the
  library's own checks (`shieldnet_link_check`, `shieldnet_client_link_check`, `sn_encoders`).
- `SN_FINISH_PHASE_MS` 0, with which no client could be admitted, is a compile error.
- Command core: a device without a `set_mode` op answers `SET_MODE` with `OK` only for the
  mode it is in, as `GET_MODE` reports it (sled 4.3). In a mode of its extension it answered
  `OK` to mode 1 and refused its own mode.
- `sn_app_seal_compressed` refuses a block that is not shorter than the body (message layer
  6.1).
- `sn_device_locks_init` returns 0 or -1 (it returned nothing): when a lock or the signal cannot be
  created, nothing is kept, the device admits nobody and `sn_device_start_tick` refuses. Check it as
  `sn_device_init_kdev` is checked; the example device, `sn_host` and the
  ESP32 benchmarks do.
- `sn_device_start_tick` returns -1 while a tick is running, and leaves that one running; it started a
  second thread, which `sn_device_stop_tick` could not stop.
- An agent bound again to the same session goes on reading where the earlier one stopped; the messages
  that one had received but not yet read were lost. `sn_primary_recv` and `sn_primary_recv_gen` with a
  buffer shorter than a segment now return it in pieces. The octets are in `sn_device`, about 1400
  bytes larger, and no longer in `sn_agent`, smaller by as much: rebuild what embeds either. An agent
  whose session was replaced no longer dispatches messages it had received and not yet read.
- An idle `sn_agent_step` returns at its timeout also while datagrams without data arrive.
- The example device (`led_device`) no longer ends the session of a client that took control while the
  agent was binding to the one before. A program with the same flag needs the same check before
  `sn_agent_end` and `sn_agent_init`.
- The host tool `sn_host`: the app echo has room for the tag of an 8192-octet message, checks the
  message number and the sizes as the library does, serves one session after another and ends those it
  gives up; the raw echo does not send a held message to the next client.
- A KCP PUSH without data no longer hides the data queued behind it. `sn_agent_step`,
  `sn_primary_recv` and the client took it for the end of what was ready: a message could wait
  until the next datagram, and a frame whose body came behind one could end the session. It is
  now skipped. No known peer sends such a segment.
- `sn_agent_step` with nothing read no longer returns before its timeout where a wait of the
  OS port can end early, as on Windows and FreeRTOS, which count a timeout in whole ticks: on
  Windows a step with a timeout of 300 ms returned after 289 ms. A step whose session ends
  during the wait without waking it (a promotion that fails for lack of memory) now returns -1
  at its timeout, where it returned 0.

[1.1.0]: https://github.com/shieldled/libshieldnet/releases/tag/v1.1.0
