package main

// Bounties: what taking an address down is worth. The bounty is locked in when
// the operator reports it, and paid only when URLhaus sees the address offline
// after having seen it work. Reporting by itself pays next to nothing, and no
// more than setting the address aside: a game that rewards sending would fill
// URLhaus with rubbish.

import (
	"strings"
	"time"
)

const (
	bountyBase   = 50
	bountyEach   = 5  // for each further attacker
	bountyCrowd  = 50 // and no more than this
	bountyRun    = 20
	bountyHidden = 20
	bountyNew    = 30
	bountyFlat   = 60 // what every address paid before bounties
	decideXP     = 5
	decidePerDay = 10
)

// downPart is one line of a bounty: base, crowd, run, hidden, new or flat.
type downPart struct {
	Why string `json:"why"`
	XP  int    `json:"xp"`
}

// bounty lists what the address is worth: as it was when it was reported, or as
// it is today.
func (n *urlNote) bounty(attackers int, now time.Time) []downPart {
	if n.Prize != nil {
		return n.Prize
	}
	if n.Paid != "" {
		return []downPart{{"flat", bountyFlat}}
	}
	out := []downPart{{"base", bountyBase}}
	if more := min(bountyCrowd, (attackers-1)*bountyEach); more > 0 {
		out = append(out, downPart{"crowd", more})
	}
	if n.Run {
		out = append(out, downPart{"run", bountyRun})
	}
	if n.Hidden {
		out = append(out, downPart{"hidden", bountyHidden})
	}
	if n.Sent != "" || n.state(now) == "new" {
		out = append(out, downPart{"new", bountyNew})
	}
	return out
}

func bountySum(parts []downPart) (sum int) {
	for _, p := range parts {
		sum += p.XP
	}
	return
}

// downAttackers counts who used an address. Caller holds b.mu.
func (b *brain) downAttackers(u string, n *urlNote) int {
	who := 0
	for _, p := range b.S.Profiles {
		for _, x := range p.URLs {
			if x == u {
				who++
				break
			}
		}
	}
	return max(who, len(n.IPs), 1)
}

// bountyLock keeps the bounty as it is at the first report. A later submission to
// URLhaus adds its part; taking the only report back opens it again.
func (b *brain) bountyLock(u string, n *urlNote) {
	switch {
	case n.Paid != "":
	case n.reported() == "":
		n.Prize = nil
	case n.Prize == nil:
		n.Prize = n.bounty(b.downAttackers(u, n), time.Now())
	case n.Sent != "":
		for _, p := range n.Prize {
			if p.Why == "new" {
				return
			}
		}
		n.Prize = append(n.Prize, downPart{"new", bountyNew})
	}
}

// bountyPay gives the bounty, once.
func (b *brain) bountyPay(u string, n *urlNote) {
	if _, worked := n.offAt(); !worked || n.Listed != "offline" || n.reported() == "" || n.Paid != "" {
		return
	}
	b.bountyLock(u, n)
	n.Paid = time.Now().UTC().Format(time.RFC3339)
	won := bountySum(n.Prize)
	b.game().DownXP += won
	b.labToast("Flatline", "A server you reported went dark, says URLhaus.")
	b.addXP("bonus", won)
}

// decided pays the operator for making up their mind about an address that was
// waiting: the same for a report and for setting it aside, once for each address.
func (b *brain) decided(n *urlNote, before string) {
	switch before {
	case "new", "wait", "known", "unsure":
	default:
		return
	}
	if n.Decide != "" {
		return
	}
	now := time.Now().UTC()
	today := 0
	for _, x := range b.S.URLInfo {
		if x.Points > 0 && strings.HasPrefix(x.Decide, now.Format("2006-01-02")) {
			today++
		}
	}
	n.Decide = now.Format(time.RFC3339)
	if today < decidePerDay {
		n.Points = decideXP
		b.game().DownXP += decideXP
		b.addXP("bonus", decideXP)
	}
}
