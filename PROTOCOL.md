# The key service protocol, version 1

`OnlineSource` can ask any service that follows this page. freemkv names no service of its
own: the user enters an address and, if the service wants one, a token. This page is what the
client sends and accepts. How a service finds a key is its own business.

## Basics

- The user enters a base address, such as `https://keys.example` or
  `https://example.org/my-keys`. The paths below are added to it. It has no `?` or `#`. A `/` at
  its end is dropped, and so is `/decode`, with which addresses ended before version 1.
- HTTPS only. Redirects are not followed. HTTP proxies are not used.
- With a token, every request has `Authorization: Bearer <token>`.
- The body of a request is JSON, with `Content-Type: application/json`.
- Keys, the Volume ID and certificates are hex without `0x`. Files and samples are standard
  Base64.
- Ignore fields you do not know. The client does the same.
- [tests/protocol](tests/protocol) has an example of every request and answer, to test a service
  with.

| Request | Purpose | Answer |
|---|---|---|
| `GET /v1/status` | Test the address and the token | 204 |
| `POST /v1/keys` | The keys of a disc | 200 and JSON |
| `GET /v1/host-cert` | A host certificate (optional) | 200 and JSON |

## Saying no

**404 with an empty body is the answer to everything a service does not serve**: no key for
this disc, a token it does not accept, a request it does not understand, no host certificate. A
service need not say which, so that a stranger learns nothing. The client reads a 404 as "no"
and never as a fault. After the first 404 to a key request it asks `/v1/status` once: 204 means
that the token is good and the disc has no key, and anything else that the token may be wrong.

| Other status | The client takes it as |
|---|---|
| 401, 403 | The token is not accepted, for a service that wants to say so |
| 429 | Too many requests |
| 408, 425, 5xx | The service has a fault, which may pass |
| Anything else | The address is wrong |

## `POST /v1/keys`

```json
{
  "type": "unit",
  "key_file": "<Base64>",
  "mkb": "<Base64>",
  "volume_id": "00112233445566778899aabbccddeeff",
  "samples": ["<Base64>", "<Base64>"]
}
```

| Field | Content |
|---|---|
| `type` | `unit` for the keys of the disc, `segment` for those of its AACS 2.1 forensic segments |
| `key_file` | The disc's key file, unchanged: `Unit_Key_RO.inf`, or `VTKF*.AACS` on an HD DVD. Its SHA-1 identifies the disc |
| `mkb` | The Media Key Block, at most 64 MiB. Absent when it could not be read |
| `volume_id` | 16 bytes. Absent when it is not known, as with many disc images |
| `samples` | 8 to 64 encrypted pieces of the disc's content, 6,144 bytes each. For `segment` they come from segments of index 1 |

Without a key file or 8 samples the client asks nothing. In a segment only every other piece opens
with the segment's key, and the client does not know which half: when one half gets no key, it asks
again with the other.

Try a key on the samples before you return it.

Answer with the Unit Keys of the disc, all that the service has. Only Unit Keys are accepted, no
Volume Unique Key or any other key they are made from:

```json
{ "keys": [{ "key": "00112233445566778899aabbccddeeff" }] }
```

For `segment`, each key has the index of its segments, 1 to 32. The list must be complete, in any
order: a gap or a repeat makes it unreadable.

```json
{ "keys": [{ "index": 1, "key": "…" }, { "index": 2, "key": "…" }] }
```

The answer is at most 1 MiB. If any key in it cannot be read, the client uses none of them and
reports a fault of the service. An empty list means the same as 404.

## `GET /v1/host-cert`

Some drives open a disc only for a host certificate. The client asks only when it has a token.

```json
{ "certificate": "02…", "private_key": "…" }
```

`certificate` is an AACS 1.0 host certificate of 92 bytes, and `private_key` its key of 20
bytes. The answer is at most 4 KiB. A scan waits up to 15 seconds and then goes on without one.
The client keeps the answer, a 404 too, for the rest of the UTC day. After a
408, a 425, a 5xx or no answer at all it asks once more, for the next scan that needs one.

## Limits

The client gives up after 10 seconds without a connection, or when nothing moves for 60
seconds. For the first byte of an answer it waits one more second for every 256 KiB it sent. At
most four requests to one host are under way at once.
