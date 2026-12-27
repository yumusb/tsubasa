// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netstack

import "fmt"

func validateMTU(mtu uint32) error {
	if mtu == 0 || mtu > maxMTU {
		return fmt.Errorf("netstack: mtu %d out of range 1..%d", mtu, maxMTU)
	}
	return nil
}
