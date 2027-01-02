# The key service protocol

`OnlineSource` can ask any service that follows this page. freemkv names no service of
its own: the user enters a URL and, if the service wants one, a token. This page is what
the client sends and accepts. How a service finds a key is its own business.

## Connection

- HTTPS only. A `http://` URL is refused before anything is sent.
- Redirects are not followed and count as a failure. HTTP proxies are not used.
- With a token, every request has `Authorization: Bearer <token>`. Without one the header
  is absent.
- The client gives up after 10 seconds without a connection, or when nothing moves for
  60 seconds. For the first byte of the answer it waits longer after a large request: one
  more second for every 256 KiB sent.
- At most four requests to one host are under way at once.

## Asking for a key

`POST` to the URL the user entered, `Content-Type: application/json`:

| Field | Content |
|---|---|
| `inf_b64` | The disc's key file, unchanged (`Unit_Key_RO.inf` on a Blu-ray) |
| `mkb_b64` | The Media Key Block, unchanged, up to 64 MiB. Empty when it could not be read |
| `vid_b64` | The 16-byte Volume ID. Absent when it is not known, as with many disc images |
| `units_b64` | 8 to 64 encrypted samples of the disc's content, 6,144 bytes each |
| `title` | The disc's own name, as plain text. Absent when it has none |

`_b64` is standard Base64. A service should try a key on the samples before it returns it.
With fewer than 8 samples the client does not ask at all. Ignore fields you do not know.

### The answer

Status 200 and a JSON object of at most 1 MiB, with one of these:

| Field | Content |
|---|---|
| `UK` | A list of Unit Keys, each 32 hex digits |
| `VUK` | The Volume Unique Key, 32 hex digits. The client works out the Unit Keys from it |

`UK` is used when both are there. An AACS 2.1 disc also has keys for its forensic segments:
the client asks for them with the same request, and its samples then come from such segments.
Answer with the complete set in index order, the key of index 1 first, or with 422. After a
422 the client may ask again with other samples. One unreadable key makes the whole answer
invalid.

```json
{ "UK": ["00112233445566778899aabbccddeeff"] }
```

| Status | The client takes it as |
|---|---|
| 200 without `UK` and `VUK`, or 422 | No key for this disc |
| 404 | No key for this disc. The client then tests the token once, to log a better reason |
| 401, 403 | The token is missing, wrong or expired |
| 429 | Too many requests |
| 408, 425, 5xx | The service has a fault |
| 3xx, any other 4xx | The URL is wrong |

Use 401 for a bad token and 422 for an unknown disc, so that users see the right message.

## Connection test

`POST` to the same URL with `{"check": true}` and the token. Answer 204 if the token is good
and 401 if it is not. Any other 2xx or 4xx, apart from 403 and 429, tells the user that the
token could not be confirmed.

## Host certificate (optional)

Some drives open a disc only for a host certificate. The client asks for one if the URL ends
in `/decode` and there is a token: `GET` on the same URL with `/hostcert` in place of
`/decode`.

Status 200 and a JSON object of at most 4 KiB:

| Field | Content |
|---|---|
| `cert` | An AACS 1.0 host certificate: 92 bytes as 184 hex digits, the first byte `02` |
| `priv` | Its private key: 20 bytes as 40 hex digits |

Any other status means "none". A scan waits up to 15 seconds and then goes on without it. The
client keeps the answer for the rest of the UTC day; after a fault (5xx except 503, or no
answer) it asks once more.
