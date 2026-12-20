package main

import (
	"database/sql"
	"fmt"
	_ "modernc.org/sqlite"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	db, err := sql.Open("sqlite", ":memory:")
	check(err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, err = db.Exec("CREATE TABLE probe(n INTEGER); INSERT INTO probe VALUES(42)")
	check(err)
	var v string
	var n int
	check(db.QueryRow("SELECT sqlite_version(), n FROM probe").Scan(&v, &n))
	if n != 42 {
		panic("readback")
	}
	fmt.Println("sqlite", v, "readback", n)
}
