//go:build !linux

package iptables

import "wallfacer-forwarder/internal/model"

func purgeStaleConntrackFlows(_ []*model.ForwardRule) int {
	return 0
}
