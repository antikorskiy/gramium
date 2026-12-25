package tui

import "sort"

// PinFirst marks pinned chats and moves them to the front in pin order; the rest keep their order.
func PinFirst(list []Contact, pins []string) []Contact {
	rank := make(map[string]int, len(pins))
	for i, k := range pins {
		rank[k] = i + 1
	}
	for i := range list {
		list[i].Pinned = rank[list[i].ID] > 0
	}
	sort.SliceStable(list, func(i, j int) bool {
		ri, rj := rank[list[i].ID], rank[list[j].ID]
		if ri > 0 && rj > 0 {
			return ri < rj
		}
		return ri > 0 && rj == 0
	})
	return list
}
