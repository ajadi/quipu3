package store

var cutoverInventoryCopyFaultSeam func(string) error

func cutoverInventoryCopyFault(phase string) error {
	if cutoverInventoryCopyFaultSeam != nil {
		return cutoverInventoryCopyFaultSeam(phase)
	}
	return nil
}

var cutoverInventoryReadFaultSeam func(string) error

func cutoverInventoryReadFault(phase string) error {
	if cutoverInventoryReadFaultSeam != nil {
		return cutoverInventoryReadFaultSeam(phase)
	}
	return nil
}
