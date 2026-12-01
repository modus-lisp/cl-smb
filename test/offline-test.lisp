;;;; test/offline-test.lisp -- cl-smb's offline checks: no server, no network.
;;;;
;;;; The wire helpers (little-endian integers, UTF-16LE with surrogate pairs, DER), the SPNEGO
;;;; wrapper both ways, and NTLMv2: an AUTHENTICATE message answering a CHALLENGE we build, whose
;;;; NTProofStr is recomputed here from MS-NLMP 4.2.4.1.1's published NTOWFv2 for User / Domain /
;;;; Password.  Everything that needs a real server is test/core.lisp, run by hand.

(defpackage #:cl-smb.test (:use #:cl) (:export #:run))
(in-package #:cl-smb.test)

(defvar *fails* 0)
(defvar *checks* 0)
(defun check (name ok &optional detail)
  (incf *checks*)
  (unless ok (incf *fails*))
  (format t "~&~:[FAIL~;ok  ~] ~a~@[ -- ~s~]~%" ok name (unless ok detail)))

(defun hex (string)
  (let ((v (make-array (/ (length string) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length v) v) (setf (aref v i) (parse-integer string :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun i (name) (intern (string name) '#:cl-smb))
(defun f (name &rest args) (apply (i name) args))

(defun challenge-message (server-challenge target-info)
  "An NTLMSSP CHALLENGE_MESSAGE (MS-NLMP 2.2.1.2) carrying SERVER-CHALLENGE and TARGET-INFO."
  (f :cat (f :ascii (format nil "NTLMSSP~c" (code-char 0))) (f :le32 2)
     (f :le16 0) (f :le16 0) (f :le32 56)                         ; TargetName: empty
     (f :le32 #x00808215)                                         ; flags
     server-challenge (f :octets 8)                               ; reserved
     (f :le16 (length target-info)) (f :le16 (length target-info)) (f :le32 56)
     (f :octets 8)                                                ; version
     target-info))

(defun av (id value) (f :cat (f :le16 id) (f :le16 (length value)) value))

(defun test-wire ()
  (let ((v (f :octets 8)))
    (f :put-u64 v 0 #x0123456789abcdef)
    (check "u64 is little-endian" (equalp v (hex "efcdab8967452301")))
    (check "u16 / u32 / u64 read back" (and (= (f :u16 v 0) #xcdef) (= (f :u32 v 4) #x01234567)
                                            (= (f :u64 v 0) #x0123456789abcdef))))
  (check "be32" (equalp (f :be32 #x01020304) (hex "01020304")))
  (check "utf16le, ASCII" (equalp (f :utf16le "Ab") (hex "41006200")))
  (check "utf16le, a surrogate pair" (equalp (f :utf16le (string (code-char #x1F600))) (hex "3dd800de")))
  (let ((s (format nil "renamed ü ~c.txt" (code-char #x1F600))))
    (check "utf16le round trip" (string= (f :from-utf16le (f :utf16le s)) s)))
  (check "DER short length" (equalp (f :der #x04 (hex "aabb")) (hex "0402aabb")))
  (check "DER long length" (equalp (subseq (f :der #x04 (f :octets 300)) 0 4) (hex "0482012c")))
  (let ((v (f :der #x30 (f :der #x02 (hex "07")) (f :der #x04 (hex "aabb")))))   ; 30 07 02 01 07 04 02 aa bb
    (check "DER path" (equal (f :der-find v 0 (length v) #x30 #x04) '(7 9)))))

(defun test-spnego ()
  (let* ((neg (f :ntlm-negotiate))
         (init (f :spnego-init neg)))
    (check "NEGOTIATE is NTLMSSP type 1" (and (equalp (subseq neg 0 8) (f :ascii (format nil "NTLMSSP~c" (code-char 0))))
                                             (= (f :u32 neg 8) 1)))
    (check "NegTokenInit names SPNEGO" (= (aref init 0) #x60))
    (let ((at (f :der-find init 0 (length init) #x60 #xa0 #x30 #xa2 #x04)))
      (check "NegTokenInit carries the token" (and at (equalp (subseq init (first at) (second at)) neg)))))
  (let ((tok (hex "4e544c4d5353500002000000")))
    (check "NegTokenResp token comes back out" (equalp (f :spnego-token (f :spnego-response tok)) tok))
    (check "a bare NTLMSSP blob is its own token" (equalp (f :spnego-token tok) tok)))
  (check "accept-completed"
         (f :spnego-accepted-p (f :der #xa1 (f :der #x30 (f :der #xa0 (f :der #x0a (hex "00")))))))
  (check "accept-incomplete is not"
         (not (f :spnego-accepted-p (f :der #xa1 (f :der #x30 (f :der #xa0 (f :der #x0a (hex "01")))))))))

(defun field (msg off)
  (let ((len (f :u16 msg off)) (at (f :u32 msg (+ off 4)))) (subseq msg at (+ at len))))

(defun test-ntlmv2 ()
  ;; MS-NLMP 4.2.4: User "User", UserDom "Domain", Passwd "Password", ServerChallenge
  ;; 0123456789abcdef; target info MsvAvNbDomainName "Domain", MsvAvNbComputerName "Server".
  (let* ((ntowfv2 (hex "0c868a403bfd7a93a3001ef22ef02e3f"))       ; MS-NLMP 4.2.4.1.1
         (server-challenge (hex "0123456789abcdef"))
         (names (f :cat (av 2 (f :utf16le "Domain")) (av 1 (f :utf16le "Server"))))
         (stamp (hex "0090d336b734c301")))
    (dolist (with-time '(nil t))
      (let* ((info (f :cat names (if with-time (av 7 stamp) (f :octets 0)) (av 0 (f :octets 0))))
             (challenge (challenge-message server-challenge info)))
        (multiple-value-bind (sc ti) (f :parse-challenge challenge)
          (check "CHALLENGE parses" (and (equalp sc server-challenge) (equalp ti info))))
        (check "AV pair lookup" (equalp (f :av-pair info 1) (f :utf16le "Server")))
        (multiple-value-bind (msg session-key) (f :ntlm-authenticate "User" "Password" "Domain" challenge)
          (let* ((nt (field msg 20)) (proof (subseq nt 0 16)) (temp (subseq nt 16)) (lm (field msg 12))
                 (label (if with-time "with a timestamp" "without a timestamp")))
            (check (format nil "AUTHENTICATE is NTLMSSP type 3 (~a)" label) (= (f :u32 msg 8) 3))
            (check (format nil "user and domain fields (~a)" label)
                   (and (equalp (field msg 36) (f :utf16le "User")) (equalp (field msg 28) (f :utf16le "Domain"))))
            (check (format nil "temp carries the target info (~a)" label)
                   (and (equalp (subseq temp 0 8) (hex "0101000000000000"))
                        (equalp (subseq temp 28 (+ 28 (length info))) info)))
            (check (format nil "NTProofStr under MS-NLMP's NTOWFv2 (~a)" label)
                   (equalp proof (natrium:hmac-md5 ntowfv2 (f :cat server-challenge temp))))
            (check (format nil "session key = HMAC-MD5(NTOWFv2, NTProofStr) (~a)" label)
                   (equalp session-key (natrium:hmac-md5 ntowfv2 proof)))
            (if with-time
                (check "the server's timestamp is used, the LM response zeroed"
                       (and (equalp (subseq temp 8 16) stamp) (equalp lm (f :octets 24))))
                (check "LMv2 = HMAC-MD5(NTOWFv2, server || client challenge) || client challenge"
                       (let ((cc (subseq temp 16 24)))
                         (equalp lm (f :cat (natrium:hmac-md5 ntowfv2 (f :cat server-challenge cc)) cc)))))))))
    (check "a non-NTLMSSP challenge is an auth error"
           (handler-case (progn (f :parse-challenge (f :octets 64)) nil)
             (cl-smb:smb-auth-error () t)))))

(defun run ()
  (setf *fails* 0 *checks* 0)
  (format t "~&--- cl-smb offline~%")
  (test-wire) (test-spnego) (test-ntlmv2)
  (format t "~&~d checks, ~d failed~%" *checks* *fails*)
  ;; An error, not NIL: test-op ignores what PERFORM returns.
  (when (plusp *fails*) (error "cl-smb offline: ~d of ~d checks failed" *fails* *checks*))
  t)
