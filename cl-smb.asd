;;;; cl-smb.asd -- an SMB 2/3 client in portable Common Lisp.

(asdf:defsystem :cl-smb
  :description "An SMB 2/3 client (file shares: Samba, a Mac's File Sharing, NAS boxes) in portable Common
Lisp, written from Microsoft's published MS-SMB2 and MS-NLMP: dialects 2.0.2 to 3.0.2, NTLMv2 password
logon inside SPNEGO, message signing (HMAC-SHA256, and AES-CMAC from 3.0), and the file operations a
file manager needs.  Crypto from natrium; the only platform dependency is SBCL's sb-bsd-sockets (modus
provides it too)."
  :version "0.1.0"
  :author "ynniv"
  :license "MIT"
  ;; sb-bsd-sockets named here, not just required by test/core.lisp: in a fresh image
  ;; nothing else loads it, and client.lisp would not read.
  :depends-on ("natrium" (:feature :sbcl (:require "sb-bsd-sockets")))
  :serial t
  :components ((:module "src" :serial t
                :components ((:file "package") (:file "wire") (:file "ntlm") (:file "client") (:file "mount"))))
  :in-order-to ((asdf:test-op (asdf:test-op :cl-smb/test))))

;;; Offline only.  test/core.lisp, against a real Samba, is run by hand (README.md).
(asdf:defsystem :cl-smb/test
  :description "cl-smb's offline checks: wire helpers, SPNEGO, NTLMv2 against MS-NLMP's vectors."
  :license "MIT"
  :depends-on ("cl-smb")
  :components ((:module "test" :components ((:file "offline-test"))))
  ;; RUN signals an error on a failure: test-op ignores what PERFORM returns.
  :perform (asdf:test-op (o c) (uiop:symbol-call :cl-smb.test :run)))
