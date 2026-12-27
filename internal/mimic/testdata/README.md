# Captured handshakes

Reference bytes the template is built from and checked against. Each was
recorded from a real browser on a local port by `cmd/hellocap`, which starts a
headless browser in a throwaway profile pointed at the recorder; no traffic
leaves the machine, and the host names are documentation names.

- `../chrome/quic_clienthello_158.hex` — one reassembled TLS ClientHello from
  Chrome 158's QUIC Initial to `a.example`. Hex, one line. It is the template
  handshakes are built from, so it is compiled into the package, and lives
  beside the code instead of here.
- `chrome158_quic_initial_flight.hex` — the two datagrams of that connection's
  first flight as they were on the wire, one a line.
- `chrome158_quic_transport_params.hex` — the quic_transport_parameters of
  twelve connections, one a line: what the generator of them is checked
  against.

- `../chrome/tls_clienthello_158.hex` — one TLS ClientHello from Chrome 158
  over TCP, to `a.example`: the template of the handshake over TCP, compiled in
  like the QUIC one.
- `chrome158_tls_clienthellos.hex` — forty more of those, one a line, to
  three names and with each of the four lengths the browser's placeholder for
  Encrypted Client Hello takes. The template must give each of them back byte
  for byte when it is handed that hello's own values. They are enough to say
  which bits are always the same: of those that are drawn none is, by chance.

Re-capture when the browser changes what it sends (its fingerprint shifts about
once a year):

    go build -o hellocap ./cmd/hellocap
    ./hellocap -out cap.jsonl -chrome <chrome> -profile <dir> -quic -names a.example
    ./hellocap -out tcp.jsonl -chrome <chrome> -profile <dir> -names a.example     (over TCP)
    ./hellocap -read cap.jsonl
