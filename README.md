# cl-smb

An SMB 2/3 client in portable Common Lisp: file shares on Samba, a Mac's File Sharing, NAS boxes and
Windows. Written from Microsoft's published protocol documents (MS-SMB2, MS-NLMP), with no FFI.

- **Dialects** 2.0.2 and 2.1, and 3.0 and 3.0.2 with a server that takes no older one (their AES-CMAC
  signatures are a tenth as fast here as 2.1's HMAC-SHA256, and nothing else in them is used).
- **Logon** with an NTLMv2 password, inside SPNEGO.
- **Signing** of every request after logon, and every reply checked: HMAC-SHA256 for 2.x, AES-CMAC with
  the SP 800-108 derived key from 3.0.
- **Files**: list, stat, read (a range, or a whole file streamed), write (a range, or a whole file),
  mkdir, rmdir, delete, rename, set a file's time, and the share's size and free space.

Crypto comes from [natrium](https://github.com/modus-lisp/natrium). The only platform dependency is
SBCL's `sb-bsd-sockets`, which [modus](https://github.com/modus-lisp/modus) provides too.

```lisp
(let ((s (smb:smb-connect "nas.local" :user "me" :password "…" :share "Public")))
  (dolist (e (smb:smb-list s "/docs"))
    (format t "~a~:[~;/~] ~d~%" (smb:smb-entry-name e) (smb:smb-entry-directory-p e) (smb:smb-entry-size e)))
  (smb:smb-get s "/docs/report.pdf" "/tmp/report.pdf")
  (smb:smb-disconnect s))
```

## A share as a filesystem

`smb-filesystem` turns a share into one function speaking modus's file protocol: the function a
modus with no operating system under it routes `OPEN`, `PROBE-FILE`, `DIRECTORY` and `LOAD` through.
Mounted, the share is files like any other, so a file manager lists it and ASDF loads from it:

```lisp
(modus-int::cab-mount "/Volumes/NAS"
  (smb:smb-filesystem "nas.local" :user "me" :password "…" :share "Public"))
(load "/Volumes/NAS/docs/notes.lisp")
```

It connects at its first use and once more if the connection dies under it. A folder's listing
answers questions about its names, and the last file read is kept, for `*smb-fs-fresh-seconds*` (3),
because those are the round trips a listing and a read cost. A second value disconnects it.

Not yet: SMB 3.1.1 (preauthentication integrity), encryption (a share that requires it is refused with
a clear error), Kerberos, and listing a server's shares.

## Testing

```sh
bin/test          # the offline suite; exits 0 only if every check passes
```

`bin/test` runs `(asdf:test-system "cl-smb")` on `$LISP` (default `sbcl`), with natrium beside
this repo as in a `kiln sync` workspace. It needs no server: the wire helpers, the SPNEGO wrapper,
and NTLMv2 checked against MS-NLMP's published NTOWFv2 vector. It takes about a second.

The rest needs a real server, so it stays out of `bin/test` and is run by hand.
`$LISP --script test/core.lisp` runs every check at 3.0.2 and again at 2.1, against a Samba that requires
signing, on 127.0.0.1:4450: user `cl-smb`, password `hunter2`, share `Public` (`SMB_HOST`, `SMB_PORT`,
`SMB_USER` and `SMB_PASSWORD` say otherwise; `SMB3_PORT` names a server that takes 3.0 and up only, for
one more check). `test/mount.lisp` checks `smb-filesystem` against the
same server (`SMB_SHARE` names another share):

```
docker run -d --name cl-smb-samba -p 4450:445 alpine:3.20 sh -c '
  apk add --no-cache samba >/dev/null &&
  (id cl-smb >/dev/null 2>&1 || adduser -D cl-smb) && (echo hunter2; echo hunter2) | smbpasswd -s -a cl-smb &&
  mkdir -p /srv/public/docs && echo hello > /srv/public/docs/hello.txt &&
  dd if=/dev/urandom of=/srv/public/docs/big.bin bs=1M count=3 2>/dev/null && chown -R cl-smb /srv/public &&
  printf "[global]\n server min protocol = SMB2_02\n server max protocol = SMB3\n server signing = mandatory\n map to guest = never\n[Public]\n path = /srv/public\n read only = no\n valid users = cl-smb\n" > /etc/samba/smb.conf &&
  exec smbd --foreground --no-process-group --debug-stdout'
```

MIT; see `LICENSE`.
