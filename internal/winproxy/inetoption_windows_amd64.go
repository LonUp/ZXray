package winproxy

// INTERNET_PER_CONN_OPTIONW: DWORD followed by an aligned eight-byte union.
type internetConnOption struct {
	option uint32
	value  uintptr
}
