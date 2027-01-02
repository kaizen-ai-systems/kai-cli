package prompt

import "syscall"

const (
	getState = syscall.TIOCGETA
	setState = syscall.TIOCSETAF // the variant that discards unread input
)
