package dv

import (
	"github.com/named-data/ndnd/dv/config"
	"github.com/named-data/ndnd/dv/nfdc"
	"github.com/named-data/ndnd/dv/table"
	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	mgmt "github.com/named-data/ndnd/std/ndn/mgmt_2022"
)

// postUpdateRib should be called after the RIB has been updated.
// It triggers a corresponding fib update and advert generation.
// Run it in a separate goroutine to avoid deadlocks.
func (dv *Router) postUpdateRib() {
	dv.updateFib()
	dv.advert.generate()
}

// updateRib computes the RIB chnages for this neighbor
func (dv *Router) updateRib(ns *table.NeighborState) {
	dv.mutex.Lock()
	defer dv.mutex.Unlock()

	if ns.Advert == nil {
		return
	}

	// TODO: use cost to neighbor
	localCost := uint64(1)

	// Trigger our own advertisement if needed
	var dirty bool = false

	// Reset destinations for this neighbor
	dv.rib.DirtyResetNextHop(ns.Name)

	for _, entry := range ns.Advert.Entries {
		// Use the advertised cost by default
		cost := entry.Cost + localCost

		// Poison reverse - try other cost if next hop is us
		if entry.NextHop.Name.Equal(dv.config.RouterName()) {
			if entry.OtherCost < config.CostInfinity {
				cost = entry.OtherCost + localCost
			} else {
				cost = config.CostInfinity
			}
		}

		// Skip unreachable destinations
		if cost >= config.CostInfinity {
			continue
		}

		// Check advertisement changes
		dirty = dv.rib.Set(entry.Destination.Name, ns.Name, cost) || dirty
	}

	// Drop dead entries
	dirty = dv.rib.Prune() || dirty

	// If advert changed, increment sequence number
	if dirty {
		go dv.postUpdateRib()
	}
}

// Check for dead neighbors
func (dv *Router) checkDeadNeighbors() {
	dv.mutex.Lock()
	defer dv.mutex.Unlock()

	dirty := false
	for _, ns := range dv.neighbors.GetAll() {
		// Check if the neighbor is entirely dead
		if ns.IsDead() {
			log.Info(dv, "Neighbor is dead", "router", ns.Name)

			// This is the ONLY place that can remove neighbors
			dv.neighbors.Remove(ns.Name)

			// Remove neighbor from RIB and prune
			dirty = dv.rib.RemoveNextHop(ns.Name) || dirty
			dirty = dv.rib.Prune() || dirty
		}
	}

	if dirty {
		go dv.postUpdateRib()
	}
}

// updateFib synchronizes the FIB with the RIB.
func (dv *Router) updateFib() {
	log.Debug(dv, "Sychronizing updates to forwarding table")

	dv.mutex.Lock()
	defer dv.mutex.Unlock()

	// Name prefixes from RIB
	names := make(map[uint64]enc.Name)
	fibEntries := make(map[uint64][]table.FibEntry)

	// Helper to add fib entries
	register := func(name enc.Name, fes []table.FibEntry, cost uint64) {
		nameH := name.Hash()
		names[nameH] = name

		// Append to existing entries with new cost
		for _, fe := range fes { // fe byval
			fe.Cost += cost
			fibEntries[nameH] = append(fibEntries[nameH], fe)
		}
	}

	// Update paths to all routers from RIB
	for hash, router := range dv.rib.Entries() {
		// Include the local router in PSD without adding a FIB route.
		if router.Name().Equal(dv.config.RouterName()) {
			names[hash] = router.Name()
			continue
		}

		// Get FIB entry to reach this router
		fes := dv.rib.GetFibEntries(dv.neighbors, hash)

		// Keep FIB keyed by real router names; control names are mapped in PET.
		register(router.Name(), fes, 0)
	}

	// Update all FIB entries to NFD
	dv.fib.UnmarkAll()
	for nameH, fes := range fibEntries {
		if dv.fib.UpdateH(nameH, names[nameH], fes) {
			dv.fib.MarkH(nameH)
		}
	}
	dv.fib.RemoveUnmarked()
	dv.fib.RebuildBiftIfChanged()
	dv.updateControlRoutes(names)
}

// Queue PET changes under the same lock and in the same order as FIB updates.
// A path or cost change alone does not change the egress router.
func (dv *Router) updateControlRoutes(reachable map[uint64]enc.Name) {
	for hash, name := range reachable {
		if _, ok := dv.controlRoutes[hash]; !ok {
			dv.queueControlRoutes("add-egress", name)
		}
	}
	for hash, name := range dv.controlRoutes {
		if _, ok := reachable[hash]; !ok {
			dv.queueControlRoutes("remove-egress", name)
		}
	}
	dv.controlRoutes = reachable
}

func (dv *Router) queueControlRoutes(cmd string, router enc.Name) {
	queue := func(prefix enc.Name, multicast bool) {
		dv.nfdc.Exec(nfdc.NfdMgmtCmd{
			Module: "pet",
			Cmd:    cmd,
			Args: &mgmt.ControlArgs{
				Name:      prefix,
				Egress:    &mgmt.EgressRecord{Name: router.Clone()},
				Multicast: multicast,
			},
			Retries: -1,
		})
	}

	// Keep the Data route in place while the router is a Sync egress.
	data := dv.pfx.GroupPrefix().Clone().Append(router...)
	if cmd == "add-egress" {
		queue(data, false)
		queue(dv.pfx.SyncPrefix(), true)
	} else {
		queue(dv.pfx.SyncPrefix(), false)
		queue(data, false)
	}
	if !router.Equal(dv.config.RouterName()) {
		queue(config.StatusDatasetPrefix(router), false)
	}
}
