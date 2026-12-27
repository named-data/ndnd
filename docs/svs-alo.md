# Ordered and unordered delivery in SvsALO

`SvsALO` supports ordered and unordered delivery over the same SVS discovery
and object-fetching machinery. Ordered delivery is the default. Applications
choose when to save progress through an independent `Checkpoint` helper.
Neither mode requires a live acknowledgement to ALO.

Publication contents are opaque to this library. Application protocols, storage,
and transaction boundaries are outside its scope. The underlying SVS protocol
and forwarder do not change with the receiver's delivery mode.

## 1. Three separate responsibilities

1. The fetch scheduler decides which objects can be requested now.
2. The delivery mode decides which fetched publications can reach subscribers.
3. The application decides which processing results are durable and can be skipped
   after restart.

Fetching a publication does not establish that its application effects are saved.
A subscriber may need referenced objects or dependencies, or it may hand work to
another application worker. `SvsALO` does not track that work or receive live
completion notifications.

## 2. Configuration

| Option | Meaning |
| --- | --- |
| `Unordered: false` | Default; deliver in publisher/boot sequence order |
| `Unordered: true` | Deliver available ordinary publications without waiting for earlier sequences |
| `InitialState` | Saved checkpoint for this instance |

Both modes accept the same checkpoint, including gaps.
The mode is receiver-local: ordered and unordered receivers can
consume the same group without negotiating with publishers or changing object
names or payloads. Normal object-client validation remains in effect.

There is no `Ack()` method or `OnStateChange` callback. The application records
its own completed processing without notifying the running transport.

## 3. Delivery order

An ordinary publication is identified by publisher name, boot time, and sequence
number. Ordered delivery applies within that publisher/boot stream. It provides
no total order across publishers or different boots.

Suppose 1 is unavailable while 2 through 5 are fetched:

| Point in time | Ordered | Unordered |
| --- | --- | --- |
| Before 1 arrives | Buffer 2 through 5 | Deliver 2 through 5 |
| After 1 arrives | Deliver 1 through 5 in order | Deliver 1; later publications may already have arrived |

Unordered delivery does not promise random order or concurrent subscriber calls.
Publication callbacks are serialized by the ALO event loop. Application processing completion
has no effect on the fetch budget or eligibility of later deliveries.

## 4. Fetch flow control and head-of-line blocking

`MaxPipelineSize` limits active ordinary publication fetches for one publisher.
The default is 10. All boots of that publisher share that limit; another
publisher has its own limit.

For example, three active requests from an older boot and seven from a newer
boot fill a limit of ten. The limit does not grant ten requests to each boot,
and the division between boots is not fixed. Scheduling rotates between boots
with eligible work and alternates due retries with new requests within a boot.
This reduces starvation without promising a fixed recovery deadline.

The scheduler counts requests marked in flight. Sequence distance, such as
`Pending - Known`, does not determine slot usage, because it can include
completed publications waiting behind a gap:

- A request occupies a slot until its completion callback is processed.
- A successful completion releases its slot, even if delivery must wait.
- A failed completion releases its slot while waiting for a retry.
- Issuing a retry occupies a slot again.

A missing sequence does not pin an entire sequence window after later requests
complete. Ordered mode still has delivery head-of-line blocking:
later fetched publications wait in memory until the earlier gap is covered.
Unordered mode removes that delivery constraint for ordinary publications.

Normal limits still apply. If every slot is occupied by an incomplete request,
new requests wait for a completion. Object-client congestion can defer new
requests. Ordered snapshot blocking and slow application callbacks can also
pause progress. These are separate from keeping completed requests in the fetch
budget because an earlier sequence is missing.

This is object-fetch concurrency, rather than a packet congestion window.
`MaxPipelineSize` does not count individual segments, bound buffered payload
bytes, or include the snapshot strategy's separate index and snapshot fetches.
`SvsALO` schedules these fetches without requiring forwarder changes.

## 5. Application checkpoints

Use the same saved bytes for `NewCheckpoint` and `SvsAloOpts.InitialState`.
Start with nil on a fresh installation. The application provides the storage
callback and decides when a publication is safe to skip after a restart.

```go
checkpoint, err := sync.NewCheckpoint(initial, func(w enc.Wire) error {
    return store.Put(key, w.Join())
})
if err != nil {
    return err
}

return alo.SubscribePublisher(enc.Name{}, func(pub sync.SvsPub) {
    if err := processAndStore(pub); err != nil {
        report(err)
        return
    }
    if err := checkpoint.Mark(pub); err != nil {
        report(err)
    }
})
```

For asynchronous processing, retain the original publication and call
`Mark` when its effects are durable. An application can also persist enough
information to finish the work later. For example, repo saves a pending
BlobFetch job before marking the command. A failed download remains a
separate job across restarts.

A named BlobFetch can include one optional ForwardingHint (experimental
non-critical TLV 0x1BC containing a Name). Use a prefix below the Sync
group where the named object can be served. This can be a different peer
from the command publisher. When pointing to your own prefix, make the
complete object available there before publishing. The repo never infers
a locator from the Sync publisher, including during history replay.
Missing or out-of-scope hints use ordinary routing. The object name must
still be in the group. Inline Data needs no hint. Older repos ignore the
field, so upgrade the repo before relying on hint-only delivery.

The repo saves an accepted hint with the pending name before marking the
publication. Restored jobs and live jobs use the same retry loop. The first
attempt uses the hint for discovery and every segment, including segment
retransmissions. If a download fails, the next attempt uses ordinary routing.
Attempts alternate until success or shutdown. A later valid hint for the same
pending object replaces the stored hint without starting another download.
An absent or invalid hint cannot clear an existing one. Cleanup retries only
the pending-list write. Certificate routing and validation remain unchanged.

Callers must serialize `Mark` calls on the same checkpoint. The example
above does this by calling `Mark` directly in the ALO subscriber. If workers
process publications concurrently, send completed publications to one
goroutine or guard the entire call with a mutex. The save callback must
finish before the next call starts and must not reenter `Mark`.

A failed save returns an error. Retry the mark or let a later successful
save include it. A crash between storing the data and saving the checkpoint
can cause replay, so handlers should tolerate duplicates.

### What the helper saves

`pub.State` carries discovery information and the producer cursor. ALO keeps
live delivery progress in memory. Saving `pub.State` directly would leave
every remote publication eligible for replay.

`Mark` merges the highest discovered sequence for each publisher and boot,
even when processing finishes out of order. It advances coverage only for
the marked publication or the ranges supplied by a completed snapshot.
It never updates the running ALO instance.

The saved bytes use `InstanceState`. Applications can treat them as opaque.

| Field | Meaning |
| --- | --- |
| `StateVector` | Highest discovered sequence per publisher and boot |
| `Received` | Positions the application has marked safe to skip on restart |

For example, suppose SVS knows through 100 and the application has completed
1–62, 64–79 and 81–100. On restart SVS advertises 100 and ALO requests only
63 and 80. Marking 63 extends the prefix through 79. Marking 80 extends it
through 100. The helper merges adjacent and overlapping ranges automatically.

The vector advances in storage only when the application saves a checkpoint.
After a crash, a newer sequence learned since the last saved delivery needs
a fresh advertisement from a peer.

### Local publishing

Save the state returned by `Publish` separately. On startup use
`initial, err := sync.RestorePublisher(savedCheckpoint, savedPublisher)` before
creating the helper and ALO. This keeps the higher local sequence for the
same producer and boot while preserving the application's remote progress.
A receive-only application can pass its saved checkpoint directly.

### Existing checkpoint data

Existing field numbers remain unchanged: `StateVector` is `0xc9`, and `Progress`
uses `0xd6` for `SeqNo` and `0xd8` for ranges. `Received` is a new field at `0xda`.
Network SVS packets are unchanged. There is no format-version field or legacy
conversion helper.

An old checkpoint with only the original vector loads that vector as sync
knowledge. Without a new `Received` field, remote receive coverage is unknown,
so older publications are fetched and delivered again. The old `Resume` field is
ignored; its latest high is never mistaken for received coverage. Further highs
can be rediscovered from peers. The local publisher boot/sequence in the vector
is retained, avoiding accidental producer-cursor reset. New-format checkpoints
preserve their supplied receive coverage on subsequent restarts.

Repo replays old checkpoints using unordered delivery. It checks local storage
for immutable publication and history snapshot segments and validates them before
use. Missing segments are fetched from the network. History index discovery
still uses the network to find newer snapshots.

Applications must tolerate replay. In particular, replay-sensitive control
handlers require their own stale-event checks; transport checkpoint replay does
not make those handlers idempotent. This conservative replay policy replaces the
previous legacy-progress migration. Do not downgrade old binaries onto new
checkpoints: their interpretation of the original vector would be different.

## 6. Restart with multiple gaps

After creating an instance with the application's saved `InitialState`, subscribe
to the publishers to recover. `SvsALO` requests eligible publications through
the saved highest sequence without waiting for another advertisement.
Processed coverage is skipped. All other positions remain eligible for retrieval.

Retry delays reset on restart. The application must reload its durable work
queue because `SvsALO` skips publications marked as processed.
`SvsALO` refetches unprocessed publications that were buffered only in memory,
so it needs no persistent inbox or saved record of those fetches.
A tail above the saved highest sequence is rediscovered from later SVS
advertisements. Normal concurrency, congestion, validation, and snapshot rules
still apply.

| Before restart | Next startup requests in either mode |
| --- | --- |
| Saved highest 6 with no processed coverage | 1–6 |
| Saved no knowledge of 1–6 | Discover 1–6 from a later advertisement, then fetch them |
| Saved 2–3 and 5–6 as processed, highest 6 | 1 and 4 |
| Delivered 80 but did not save it as processed | 80 remains eligible for fetching |
| Saved 80 as processed while 63 remains unfinished | Fetch 63; skip 80 |

Request selection follows the same supplied checkpoint in both modes. Delivery
still differs: ordered mode waits for earlier unfinished positions; unordered
mode delivers whichever required publications become available. Already
processed intervals do not create delivery barriers.

## 7. Retries, availability, and stopping

Ordinary publication failures use the same exponential backoff in both modes.
The first delay is between one and two seconds. The next delays grow until the
nominal ceiling reaches one minute; jitter chooses the upper half of the current
interval, so the saturated delay is between 30 and 60 seconds.

A retry becoming due does not bypass concurrency or congestion checks. Due
retries share scheduling opportunities with new publications. When an object fetch
exhausts its retries, `SvsALO` keeps the gap open and schedules another attempt.

Stopping cancels ordinary retry timers and releases blocked sends to `outpipe`.
Already issued object-client requests are not cancelled; their late callbacks
are ignored for delivery after stopping.

This policy does not manufacture unavailable data. Recoverability depends on the
publisher, repository, or another source retaining the required objects. Backoff
bounds retry frequency, not the total time needed to recover.

Snapshot index and history-object retrieval are controlled by the snapshot
strategy, including their retry behavior. They are outside the ordinary
publication scheduler's concurrency count and capped-backoff implementation.

## 8. Snapshots and processing coverage

`SnapshotNull` and `SnapshotNodeHistory` work in both modes. A nil strategy selects
`SnapshotNull`. `SnapshotNodeLatest` works in ordered mode and is rejected with
`Unordered`, because it discards older boot history.

Ordered delivery honors the strategy's snapshot blocking. Unordered delivery can
fetch and deliver ordinary publications while a history snapshot or its index is
pending. Strategy-specific snapshot requests remain outside the ordinary fetch
budget.

A snapshot publication includes `Coverage`, a list of inclusive `SvsPubRange`
intervals newly supplied by the snapshot. Each interval identifies a publisher,
boot, first sequence, and last sequence. The app records those intervals only
after all required snapshot content is recoverable. An ordinary publication
instead identifies its single sequence through `Publisher`, `BootTime`, and
`SeqNum`.

Call `Mark` on the original snapshot once all required entries are durable.
A snapshot covering 11 through 20 leaves earlier unfinished work through 10
eligible for replay.
Compressed snapshots can contain multiple entries; completing one entry does not
establish completion of their entire enclosing snapshot.

A supported snapshot strategy may establish coverage for missing ordinary
publications. An arbitrary newer application state does not by itself establish
that a missing transport publication can be skipped. Replacement of older boots
remains part of the selected strategy's semantics.

## 9. Buffering and synchronization

The bounded `outpipe` remains a channel of 256 publications. Sends occur outside
the main state mutex so callbacks can publish without deadlocking a sender
waiting for channel space. A separate send mutex preserves batch order. Fetch
completions and retry timers can run concurrently; serialized subscriber calls
do not eliminate the need to protect transport state.

A full channel applies backpressure. Slow callbacks delay later subscriber calls
and other event-loop activity. A callback must not wait for a future publication
that needs that same event loop to be delivered. It may hand processing to a
worker, with durable completion tracked by the application.

Neither the channel nor the fetch limit bounds total memory. Ordered delivery
can accumulate completed payloads behind a gap. Unordered delivery can retain
fetch bookkeeping above a gap, and consumers can queue unfinished work. There is
no additional pending-byte budget or automatic discard policy.

## 10. Choosing a mode and implementation boundaries

Use ordered delivery when later publications must wait for earlier publisher/boot
sequences. Use unordered delivery when available publications can be useful
before all history arrives. Neither choice supplies application dependency
tracking, ordering across publishers, atomic visibility, or exactly-once effects.

The same checkpoint helper works with either mode.
The application owns storage and decides when processing is complete.
`SvsALO` reads the checkpoint at startup. It needs neither a live completion
API nor a persistent inbox.

Implementation references:

- [Options and event loop](../std/sync/svs_alo.go).
- [Fetching, delivery, retries, processed ranges, and snapshots](../std/sync/svs_alo_data.go).
- [Checkpoint helper](../std/sync/svs_checkpoint.go).
- [Initial state and validation](../std/sync/svs_alo_initial_state.go).
- [Publication metadata](../std/sync/svs_pub.go).

### Discovering an object at a repository

For an Interest with both `CanBePrefix` and `MustBeFresh`, the repository
looks for stored Data named `<prefix>/<Version>` or
`<prefix>/<Version>/<Segment>`. It compares canonical numeric versions
across both forms and returns the original signed packet. For a segmented
version it prefers segment zero and otherwise returns a stored segment of
that version. A version-qualified request stays at that version.

For example, a request for `/report` returns `/report/v=256` ahead of
`/report/v=255/seg=0`. If the only newer packet is `/report/v=257/seg=4`,
that packet wins even if segments zero through three are missing. Discovery
does not inspect FinalBlockID or check completeness. The consumer can fetch
the remaining segments using the discovered version.

The repository keeps its existing storage policy. Inline BlobFetch can
store unsegmented Data. The receive hook still handles version/child names.
An updated object client using `NoMetadata` can consume a direct version
in the discovery reply. Older segment-only clients need their existing
prefixes to keep serving segmented versions.

The lookup uses the Data name alone. It requires no RDR metadata and has
no packet-type exceptions. If neither direct form matches, the repo uses
ordinary prefix matching, which can return a nested name such as a CertList.
Other flag combinations and local store lookups keep their usual behavior.
The result describes local repository state. Another replica or an intervening
cache may return a different version.
