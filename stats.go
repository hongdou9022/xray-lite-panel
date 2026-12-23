package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
)

// rawCodec lets us speak gRPC with hand-encoded protobuf bytes, so the panel
// does not need to depend on xray-core's Go module (keeps the binary tiny and
// independent of the Go version xray-core requires).
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(*[]byte)
	if !ok {
		return nil, errors.New("rawCodec: unexpected type")
	}
	return *b, nil
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	b, ok := v.(*[]byte)
	if !ok {
		return errors.New("rawCodec: unexpected type")
	}
	*b = append((*b)[:0], data...)
	return nil
}

func (rawCodec) Name() string { return "proto" }

// queryUserStats calls xray.app.stats.command.StatsService/QueryStats with
// pattern "user>>>" and returns a map of stat name -> value.
//
// Proto definition (xray-core/app/stats/command/command.proto):
//
//	message QueryStatsRequest { string pattern = 1; bool reset = 2; }
//	message QueryStatsResponse { repeated Stat stat = 1; }
//	message Stat { string name = 1; int64 value = 2; }
func queryUserStats(addr string) (map[string]int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cc, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})),
	)
	if err != nil {
		return nil, err
	}
	defer cc.Close()

	var req []byte
	req = protowire.AppendTag(req, 1, protowire.BytesType)
	req = protowire.AppendString(req, "user>>>")

	var resp []byte
	if err := cc.Invoke(ctx, "/xray.app.stats.command.StatsService/QueryStats", &req, &resp); err != nil {
		return nil, err
	}

	out := map[string]int64{}
	for len(resp) > 0 {
		num, typ, n := protowire.ConsumeTag(resp)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		resp = resp[n:]
		if num == 1 && typ == protowire.BytesType {
			b, m := protowire.ConsumeBytes(resp)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			resp = resp[m:]
			name, val := parseStat(b)
			if name != "" {
				out[name] = val
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, resp)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			resp = resp[m:]
		}
	}
	return out, nil
}

func parseStat(b []byte) (string, int64) {
	var name string
	var val int64
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", 0
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return "", 0
			}
			name = s
			b = b[m:]
		case num == 2 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return "", 0
			}
			val = int64(v)
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return "", 0
			}
			b = b[m:]
		}
	}
	return name, val
}

// probeStats is used by the `-probe-stats` debug flag.
func probeStats(addr string) (map[string]int64, error) { return queryUserStats(addr) }

// reload renders the Xray config from state, validates it and restarts xray.
func (p *Panel) reload(reason string) error {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()

	p.mu.Lock()
	cfg, err := buildXrayConfig(p.State)
	if err != nil {
		p.mu.Unlock()
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		p.mu.Unlock()
		return err
	}
	sig := activeSignature(p.State, time.Now().Unix())
	p.mu.Unlock()

	if err := p.xray.Apply(b, reason); err != nil {
		return err
	}
	p.mu.Lock()
	p.activeSig = sig
	p.mu.Unlock()
	return nil
}

// statsLoop polls Xray traffic counters every 20s.
func (p *Panel) statsLoop(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.pollStats()
		}
	}
}

func (p *Panel) pollStats() {
	addr := apiAddr(p.State.Settings.APIPort)
	m, err := queryUserStats(addr)
	now := time.Now().Unix()

	p.mu.Lock()
	changed := p.applyDueResetsLocked(now)
	deltas := map[string][2]int64{}
	if err == nil {
		var sumUpDelta, sumDownDelta int64
		rawReset := false
		for _, c := range p.State.Clients {
			if c == nil {
				continue
			}
			up := m[fmt.Sprintf("user>>>%s>>>traffic>>>uplink", c.Name)]
			down := m[fmt.Sprintf("user>>>%s>>>traffic>>>downlink", c.Name)]
			if c.Status(now) == "active" && (up < c.RawUp || down < c.RawDown) {
				rawReset = true
			}
			dUp := up - c.RawUp
			if dUp < 0 { // xray restarted, counters reset
				dUp = up
			}
			dDown := down - c.RawDown
			if dDown < 0 {
				dDown = down
			}
			if dUp != 0 || dDown != 0 || up != c.RawUp || down != c.RawDown {
				c.UsedUp += dUp
				c.UsedDown += dDown
				c.RawUp = up
				c.RawDown = down
				changed = true
				if dUp != 0 || dDown != 0 {
					deltas[c.ID] = [2]int64{dUp, dDown}
					sumUpDelta += dUp
					sumDownDelta += dDown
				}
			}
		}

		// Live rate is derived from the same StatsService deltas. The first
		// sample (or one right after an Xray restart) is used as a baseline.
		if rawReset || !p.speedInit {
			p.speedUp, p.speedDown = 0, 0
			p.speedInit = true
		} else if p.speedAt > 0 {
			dt := now - p.speedAt
			if dt > 0 && dt <= 300 {
				p.speedUp = (sumUpDelta + dt/2) / dt
				p.speedDown = (sumDownDelta + dt/2) / dt
			} else {
				p.speedUp, p.speedDown = 0, 0
			}
		}
		p.speedAt = now
	}

	stale := activeSignature(p.State, now) != p.activeSig
	if changed {
		_ = p.saveLocked()
	}
	p.mu.Unlock()

	if len(deltas) > 0 && p.traffic != nil {
		p.traffic.AddBatch(now, deltas)
	}
	if stale {
		_ = p.reload("client status changed")
	}
}
