# Examples of the key service protocol

One example of each request and answer of [PROTOCOL.md](../../PROTOCOL.md), to test a service
with. The client's own tests send and read these same files. The disc, the keys and the
certificate are invented; the certificate has no valid signature.

Give your service these keys for the disc whose key file has the SHA-1
`e764ef27571a5ad483affbf08b04438c36a891c0`:

- Unit Keys: those in `unit-answer.json`. The first opens the samples in `unit-request.json`.
- Segment keys: those in `segment-answer.json`. The first opens the samples in
  `segment-request.json`, which is a request as for a disc image: no MKB and no Volume ID.

Then ask it, with your address and token:

```sh
curl -i -H "Authorization: Bearer $TOKEN" "$BASE/v1/status"
curl -i -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d @unit-request.json "$BASE/v1/keys"
curl -i -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d @segment-request.json "$BASE/v1/keys"
curl -i -H "Authorization: Bearer $TOKEN" "$BASE/v1/host-cert"
```

The first gives a 204 without a body, the two key requests the keys above, and the last one a
certificate in the form of `host-cert-answer.json`, or a 404 if your service has none.
