# Ordered and unordered delivery in SvsALO

`SvsALO` supports ordered and unordered delivery over the same SVS discovery
and object-fetching machinery. Delivery order and durable receive progress are
separate choices. Ordered delivery is the default; explicit application
acknowledgement is available in either mode and required for unordered delivery.

This document describes the `SvsALO` delivery contract, implementation boundaries,
and trade-offs. The underlying SVS protocol and forwarder are outside its scope.
Publication contents are opaque to this library; application protocols and their
integration are also outside this document's scope.

## 1. Why two delivery modes?

An advertised sequence number tells a receiver that publications exist. It does
not guarantee that every earlier publication is currently retrievable. An old
publication may be unavailable while newer publications remain available.

For an application that interprets publications as a sequential log, delivering
later entries before a missing entry can be incorrect. Ordered delivery keeps
that sequencing at the transport boundary.

Other applications can use independent updates before all history arrives.
Holding every later update behind an unrelated missing publication delays useful
work. Unordered delivery lets the application decide which received updates it
can use and which need to wait for dependencies.

The delivery contract separates three questions:

1. Can another publication be fetched with the available concurrency?
2. Can a fetched publication be delivered to the application?
3. Has the application made it safe to omit that publication after restart?

The fetch scheduler answers the first question, the delivery mode answers the
second, and explicit Ack plus saved resume state answers the third.

## 2. Configuration and compatibility

| Configuration | Delivery | How the application saves receive progress |
| --- | --- | --- |
| `Unordered: false`, `OnStateChange: nil` | Ordered; default | Handle the publication, then save `pub.State` |
| `Unordered: false`, `OnStateChange` set | Ordered with explicit Ack | Save application data, call `pub.Ack()`, persist callback state |
| `Unordered: true`, `OnStateChange` set | Unordered with explicit Ack | Same Ack contract as ordered mode |
| `Unordered: true`, `OnStateChange: nil` | Invalid | Constructor returns an error |

`Ack()` is a no-op for the default ordered configuration. Setting
`OnStateChange` explicitly opts into acknowledgement semantics, including when
`Unordered` is false. The absence of an Ack call has different consequences
in these two configurations; examples must identify which contract they use.

The default ordered configuration does not require acknowledgement. Both
delivery modes use the shared fetch scheduler and retry policy described below.

The mode is a receiver-local choice. Ordered and unordered receivers can consume
publications from the same group without negotiating with the publisher. Object
names, publication contents, and normal validation configuration do not acquire
a different network format. Explicit ordered and unordered delivery use the same
resume representation, so changing that delivery choice does not require a
second persistent-state format. Snapshot-strategy restrictions still apply.

## 3. What ordering means

An ordinary publication is identified by its publisher name, boot time, and
sequence number. Ordered delivery applies within that publisher/boot stream.
It provides no total ordering across publishers or across their different boots.
The snapshot strategy may additionally replace or cover historical sequences.

Suppose sequence 1 is missing and fetches 2 through 5 succeed:

| Point in time | Ordered delivery | Unordered delivery |
| --- | --- | --- |
| Before 1 arrives | No publication delivered | 2, 3, 4, and 5 can be delivered |
| After 1 arrives | Deliver 1, 2, 3, 4, 5 | Deliver 1; later sequences may already have been delivered |

Unordered means there is no requirement to wait for an earlier sequence. It does
not promise a particular completion order, random order, or concurrent callbacks.
Subscriber callbacks are serialized by the `SvsALO` event loop.

Explicit Ack does not gate delivery of the next publication. In ordered mode,
once publications are fetched in a contiguous sequence, the application can
receive the sequence even if it has not acknowledged earlier deliveries. Those
unacknowledged deliveries remain eligible for recovery after restart.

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
These scheduling rules are implemented in the SDK and require no forwarder support.

## 5. Fetched, delivered, recoverable, and acknowledged

These stages have different meanings:

```text
advertised -> requested -> fetched -> delivered -> recoverable by application
                                                        |
                                                        v
                                                Ack updates memory
                                                        |
                                                        v
                                              resume state persisted
```

The configured object client supplies the fetched result and applies its normal
validation policy. Delivery order does not change that policy. The SDK does not
interpret payload contents, external resource requirements, or application
transaction boundaries.

Delivery only means the SDK handed a publication to a subscriber. It does not
mean the application has completed its processing or saved the required data.

A publication becomes recoverable when the application has durably saved enough
to resume handling it after restart. This can be its resulting application state
or a durable copy of the publication awaiting further processing. An update held
only in an in-memory queue is not recoverable.

In explicit Ack mode, the application must establish recoverability before
calling `pub.Ack()`. If several subscribers receive the same publication, they
share the publication's Ack coverage. There is no separate acknowledgement
barrier for each subscriber; the application must coordinate their durable needs.

## 6. The Ack contract

For both ordered and unordered explicit-Ack configurations:

1. Handle the publication or place enough information in durable application storage.
2. Call `pub.Ack()` and handle any error.
3. Persist the resume bytes supplied to `OnStateChange` before the callback returns.

While the instance is active, repeated Ack calls for the same coverage are safe.
Explicit Ack returns an error after the instance stops. Ack is local receive
bookkeeping: it sends no network acknowledgement, deletes no publisher data,
and does not itself write storage.

Ack says that the application no longer needs the SDK to retrieve the covered
publication on restart. This is why simply marking a successful fetch as done
would be unsafe: a process could exit before the application saves its contents.

`OnStateChange` runs serially with subscriber callbacks and outside the state
mutex. Notifications can be coalesced. There is no promise of one callback per
Ack; each callback receives a freshly serialized state. Observing a new highest
sequence, producing a local publication, and receiving snapshot coverage can
also schedule it.

In explicit Ack mode, save resume state through `OnStateChange`, including after
local publishing. Do not independently persist `pub.State` or the state returned
by `Publish`: either may predate another acknowledgement and overwrite a newer
checkpoint.

`OnStateChange` has no error return. The application must handle persistence
failure explicitly instead of treating that state as saved. Notify supervisory
code or terminate according to the application's failure policy. Do not call
`Stop()` synchronously from a subscriber or state callback: it needs the event
loop to receive its stop signal. There is also no implicit final checkpoint flush
on shutdown; complete required saves before an intentional stop.

### Failure and restart consequences

| Interruption point | Consequence |
| --- | --- |
| Before application data is saved | Publication remains unacknowledged and can be fetched again |
| After application data is saved, before Ack | Recovery can repeat application handling |
| After Ack, before its resume state is saved | Recovery can repeat application handling |
| After both application data and resume state are saved | Acknowledged coverage can be skipped |
| Resume state saved before application data is recoverable | Contract violation; restart can skip necessary data |

Application handling must tolerate duplicates. Explicit Ack provides a recovery
boundary, not exactly-once effects or an automatic transaction across application
storage and resume storage.

## 7. Persisting several gaps

For each received publisher/boot, explicit Ack persistence records:

- A contiguous acknowledged cursor in `InstanceState.StateVector`.
- The highest observed sequence in `ReceiveProgress.LatestSeqNo`.
- Inclusive acknowledged ranges above the cursor in `ReceiveProgress.AckedRanges`.

Ranges are sorted, merged, and disjoint. A range touching the cursor is folded
into it. The gaps are represented by the complement of acknowledged coverage,
rather than by a separate list of failed fetches.

For example:

```text
through:       62
acked ranges:  [64, 79], [81, 100]
latest:        100
missing Ack:   63, 80
```

A reload can request 63 and 80 without fetching the acknowledged tail again.
Acknowledging 63 advances the cursor to 79; acknowledging 80 then advances it to
100 and removes the remaining ranges.

An unacknowledged position might be an unfetched publication, a failed fetch,
a result buffered by ordered delivery, or a delivered publication whose durable
handling is incomplete. A gap in this record is not by itself a fetch-error report.

Saving only the contiguous cursor would be simpler, but an early permanent gap
could cause a large successfully processed tail to be requested on every reload.
The ranges preserve that successful work. Their size depends on fragmentation:
an alternating pattern of acknowledged and unacknowledged sequences can still
require many ranges. The representation is compact for runs, not constant-size.

The resume extension is local metadata and is not added to SVS network state
vectors. A lower subsequent advertisement cannot reduce its saved highest
observed sequence. Producer sequence progress and consumer acknowledgement
progress are tracked separately. Serialization uses the consumer Ack cursor for
received streams and the producer sequence cursor for the current local publisher.
Acknowledging a received publication does not advance the local producer sequence.

## 8. What happens on restart?

### Explicit Ack in either mode

The application supplies its saved bytes through `InitialState` and subscribes
to the publishers it wants to recover. The SDK restores the contiguous cursor,
acknowledged ranges, and highest observed sequence. Subscription starts eligible
fetches without requiring another advertisement of that saved highest sequence.

Acknowledged ranges are skipped; unacknowledged positions are requested again.
Previously fetched but unacknowledged payloads are not restored from a persistent
SDK inbox. Retry delays and in-memory fetch state reset. Ordinary scheduling,
congestion, and snapshot rules still apply during recovery.

Ordered delivery resumes in sequence order, skipping coverage the application
has already acknowledged. Unordered delivery exposes available unacknowledged
publications without waiting for earlier gaps. An app that Acked a durable queue
must reload and process that queue itself: the SDK intentionally skips its entries.

### Default ordered configuration

With `OnStateChange` unset, the application handles a publication and saves
`pub.State`. The saved receive cursor is based on
contiguous fetched progress; `Ack()` does nothing.

If progress through 52 was saved while 53 was missing, later results waiting in
memory are lost when the process exits. Reload restores 52. This configuration
does not save the highest observed tail or sparse consumer Ack ranges. A new
sync advertisement must rediscover that tail before it is fetched again.

### Worked recovery cases

These cases use six ordinary publications and explicit Ack in both modes:

| Before restart | Ordered fetches after restart | Unordered fetches after restart |
| --- | --- | --- |
| All delivered; none Acked | 1 through 6 | 1 through 6 |
| All delivered; only 2, 3, 5, 6 Acked | 1 and 4 | 1 and 4 |
| Fetches 1 and 4 incomplete; Ack every delivered publication | 1 through 6; ordered delivery exposed none | 1 and 4; the others were delivered and Acked |

The third case needs at least three active slots to leave one slot available
while two requests remain incomplete. If those two requests instead fail, they
release their slots during backoff.

In these examples, recovery uses the saved highest sequence without a new sync
advertisement. The request lists describe the SDK's object-fetch requests;
satisfying those requests depends on object availability. Application payloads
and resume state must survive the restart in the application's chosen storage.

## 9. Retries, availability, and stopping

Ordinary publication failures use the same exponential backoff in both modes.
The first delay is between one and two seconds. The next delays grow until the
nominal ceiling reaches one minute; jitter chooses the upper half of the current
interval, so the saturated delay is between 30 and 60 seconds.

A retry becoming due does not bypass concurrency or congestion checks. Due
retries share scheduling opportunities with new publications. A missing position
is not declared recovered because one object-fetch attempt exhausts its retries.
The SDK continues to retain the need for that publication and can try again.

Stopping cancels ordinary retry timers and releases blocked sends to `outpipe`.
Already issued object-client requests are not cancelled; their late callbacks
are ignored for delivery after stopping.

This policy does not manufacture unavailable data. Recoverability depends on the
publisher, repository, or another source retaining the required objects. Backoff
bounds retry frequency, not the total time needed to recover.

Snapshot index and history-object retrieval are controlled by the snapshot
strategy, including their retry behavior. They are outside the ordinary
publication scheduler's concurrency count and capped-backoff implementation.

## 10. Snapshots and coverage

`SnapshotNull` and `SnapshotNodeHistory` are supported in either delivery mode.
A nil strategy selects `SnapshotNull`. `SnapshotNodeLatest` is supported in
ordered mode and is rejected with `Unordered`: it intentionally discards older
boot history, which conflicts with this unordered recovery contract.

Ordered delivery honors the strategy's snapshot blocking. Unordered delivery can
fetch and deliver ordinary publications while a history snapshot or its index is
pending. The snapshot strategy still manages its own requests and state changes.

In explicit Ack mode, receiving a snapshot does not automatically acknowledge it.
Its Ack covers the new sequence range supplied by that snapshot. The application
must durably preserve the supplied snapshot or a sufficient resulting state
before calling Ack. Earlier separately delivered but unacknowledged publications
retain their own Ack obligations. This also applies to compressed history whose
entries represent multiple original publications.

A supported snapshot strategy can establish coverage for missing ordinary
publications. This is distinct from assuming that any newer application state
covers every transport gap. Application state outside a supported coverage
contract cannot by itself retire missing transport history.

Snapshot replacement and discarded older boots remain part of the chosen
strategy's semantics. Ordered delivery alone does not promise retention of all
past boots when the application selects a replacement strategy.

## 11. Buffering, callbacks, and synchronization

The bounded `outpipe` is a channel of 256 publications. Sends occur outside
the main state mutex so a subscriber can Ack or publish without deadlocking a
sender waiting for channel space. A separate send mutex preserves batch order.
The state mutex protects concurrent fetch completions, retry timers, application
Ack calls, and serialization; serialized subscriber callbacks do not eliminate
those other sources of concurrency, including on WebAssembly event callbacks.

A full `outpipe` applies backpressure. Slow callbacks can delay other subscribers
and resume-state persistence. A subscriber must not block waiting for a future
publication delivered through that same event loop. It can hand work to an
application worker, but should Ack only after that work becomes recoverable.

The channel bound and fetch limit are not a bound on total memory. Ordered mode
can accumulate many completed payloads behind an early gap. Unordered mode can
accumulate fetch bookkeeping above a gap or pending work queued by a consumer.
There is no separate pending-data budget or automatic discard policy. Consumers
must account for retained payloads and unfinished work when sizing memory.

## 12. Selecting a delivery mode

Choose the mode according to the callback-order contract the consumer needs:

| Consumer requirement | Configuration |
| --- | --- |
| Withhold later publications until earlier sequences are covered | Ordered |
| Deliver available publications without waiting for earlier sequences | Unordered |
| Persist acknowledged progress independently of delivery order | Explicit Ack with either mode |
| Use `pub.State` persistence without explicit Ack | Default ordered configuration |

The library treats publication contents as opaque. It cannot determine whether
processing one publication requires another, whether referenced resources are
available, or whether application state is consistent. Ordered delivery provides
publisher/boot sequence order; it adds no ordering across publishers, transaction
atomicity, or application-level dependency tracking.

Unordered consumers must accept callbacks without a publisher/boot sequence-order
guarantee. The library does not supply a second ordering or staging layer after
those callbacks. Any further scheduling, buffering, processing, and visibility
rules belong to the consumer's protocol.

Ack has the same durable-handling contract regardless of these processing rules.
The consumer may acknowledge after saving either its processing result or enough
data to recover unfinished work. It must then restore that durable work itself,
since the SDK skips acknowledged coverage on restart.

## 13. Design rationale and limits

Ordered delivery is the default so consumers can rely on publisher/boot sequence
order without additional configuration. Unordered delivery is explicit because
it changes that callback-order contract.

Application persistence and receive progress are separate for several reasons:

- Automatically acknowledging fetched bytes could lose work before application persistence.
- Saving only a contiguous cursor would repeat successful tail fetches after an early gap.
- A persistent SDK inbox would require payload storage, replay, cleanup, and storage-backend contracts.
- Waiting for an entire gap before exposing later publications would retain the delivery stall.

The application owns durable handling; the SDK resume record tracks acknowledged
coverage and the highest observed sequence. The SDK supplies no persistent inbox,
per-subscriber Ack barrier, exactly-once processing guarantee, or automatic
retirement of permanently missing history.

Snapshot fetching has its own strategy-specific policy. Fetch concurrency limits
do not bound total pending memory. Coverage of missing history comes from the
selected snapshot strategy or explicit publication acknowledgement, not from an
arbitrary newer application checkpoint. A missing Ack records incomplete durable
receive progress; it does not identify a particular fetch or processing error.

## 14. Implementation references

- [Options and event loop](../std/sync/svs_alo.go): mode selection, serialized callbacks, shutdown.
- [Fetching and delivery](../std/sync/svs_alo_data.go): active-request accounting, fairness, retry, ordered buffering, and snapshot handoff.
- [Acknowledgement](../std/sync/svs_alo_ack.go): range merging, cursor advancement, and application Ack hooks.
- [Resume serialization](../std/sync/svs_alo_initial_state.go): producer/consumer cursor selection and restore validation.
- [Local state schema](../std/ndn/svs_ps/definitions.go): `ReceiveProgress` and `SeqNoRange`.
