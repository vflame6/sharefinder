package scanner

import (
	"encoding/xml"
	"time"
)

// sharefinderRun is the XML output as tests read it back: sharefinder itself
// only writes it.
type sharefinderRun struct {
	Version            string    `xml:"version,attr"`
	Command            string    `xml:"command,attr"`
	TimeStart          time.Time `xml:"time_start,attr"`
	FormattedTimeStart string    `xml:"formatted_time_start,attr"`
	Hosts              []Host    `xml:"hosts>host"`
	TimeEnd            timestamp `xml:"time_end"`
}

type timestamp struct {
	Time          time.Time `xml:"time,attr"`
	FormattedTime string    `xml:"formatted_time,attr"`
}

// parseSharefinderRun parses the XML output of a scan.
func parseSharefinderRun(content []byte) (*sharefinderRun, error) {
	r := &sharefinderRun{}
	err := xml.Unmarshal(content, r)
	return r, err
}
