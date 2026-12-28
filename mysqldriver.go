package mysqldriver

import (
	"database/sql/driver"
)

var Used = false
var cd = Driver{}

func Use() driver.Driver {
	Used = true
	return &cd
}

func GetDriver() driver.Driver {
	return &cd
}
