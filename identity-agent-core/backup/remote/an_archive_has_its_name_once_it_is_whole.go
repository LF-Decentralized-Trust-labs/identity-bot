package remote

import "strings"

// AN ARCHIVE HAS ITS NAME ONCE IT IS WHOLE.
//
// A store that is written in place (a folder reached over SFTP or SMB) holds
// whatever had arrived when the writing ended. So an archive is written
// there under a name no archive has, which no listing answers and no restore
// takes, and is given its own name only when all of it has been written and
// the file closed without an error. One that did not get that far is removed
// then, and whatever an earlier run left under such a name is removed by the
// next run into the same folder.
//
// The object stores (S3, Google Cloud Storage, Azure, Google Drive) keep
// nothing of a request that did not end. WebDAV is written by one request
// too, and what a WebDAV server keeps of one that was cut short is that
// server's choice: some keep what had arrived, at the archive's name. It is
// not written under another name and moved here; that is in the limits of
// ADR-029 Amendment 16.

// stillArriving ends the name an archive is written under until it is whole.
// It is not ".iab", which is what a listing answers.
const stillArriving = ".arriving"

func whileItArrives(name string) string { return name + stillArriving }

func isStillArriving(name string) bool { return strings.HasSuffix(name, stillArriving) }
