;;;; test/mount.lisp -- SMB-FILESYSTEM against a real Samba: $LISP --script test/mount.lisp
;;;;
;;;; The same server as test/core.lisp (SMB_HOST, SMB_PORT, SMB_USER, SMB_PASSWORD; SMB_SHARE,
;;;; default Public).  Every operation of the file protocol, in a scratch folder it makes and
;;;; removes at the share's root; then the session is killed under the function and the next
;;;; operation has to make a new one.

(load "~/quicklisp/setup.lisp")
(let ((root (make-pathname :name nil :type nil :directory (butlast (pathname-directory *load-truename*) 2)
                           :defaults *load-truename*)))
  (dolist (d (directory (merge-pathnames "*/" root))) (push d asdf:*central-registry*)))
(require :sb-bsd-sockets)
(handler-bind ((warning #'muffle-warning)) (asdf:load-system :cl-smb))

(defvar *fails* 0)
(defvar *checks* 0)
(defun check (name ok &optional detail)
  (incf *checks*)
  (unless ok (incf *fails*))
  (format t "~&~:[FAIL~;ok  ~] ~a~@[ -- ~s~]~%" ok name (unless ok detail)))

(defun env (name default) (or (sb-ext:posix-getenv name) default))
(defun octets (string) (map '(vector (unsigned-byte 8)) #'char-code string))
(defun text (octets) (map 'string #'code-char octets))

(multiple-value-bind (fs close)
    (smb:smb-filesystem (env "SMB_HOST" "127.0.0.1") :port (parse-integer (env "SMB_PORT" "4450"))
                        :user (env "SMB_USER" "cl-smb") :password (env "SMB_PASSWORD" "hunter2")
                        :share (env "SMB_SHARE" "Public"))
  (let ((d (format nil "/cl-smb-mount-~d" (random 1000000))))
    (unwind-protect
         (progn
           (check "the root is a folder" (and (funcall fs :exists "/") (funcall fs :dir-p "/")))
           (check "the scratch folder is not there yet" (not (funcall fs :exists d)))
           (check "a file in a missing folder is made, folders too" (eql 0 (funcall fs :create (format nil "~a/a/b.txt" d))))
           (check "it exists, empty" (and (funcall fs :exists (format nil "~a/a/b.txt" d)) (eql 0 (funcall fs :size (format nil "~a/a/b.txt" d)))))
           (check "asked as a folder, a file is not one" (not (funcall fs :exists (format nil "~a/a/b.txt/" d))))
           (check "its folder is one" (and (funcall fs :exists (format nil "~a/a/" d)) (funcall fs :dir-p (format nil "~a/a" d))))
           (let ((v (octets "hello, share")))
             (check "write-bytes" (eql 5 (funcall fs :write-bytes (format nil "~a/a/b.txt" d) 0 v 0 5)))
             (check "write-bytes at an offset" (eql 7 (funcall fs :write-bytes (format nil "~a/a/b.txt" d) 5 v 5 12)))
             (check "write-byte" (eql 1 (funcall fs :write-byte (format nil "~a/a/b.txt" d) 12 (char-code #\!)))))
           (check "the size follows the writes" (eql 13 (funcall fs :size (format nil "~a/a/b.txt" d))))
           (check "read" (string= (text (funcall fs :read (format nil "~a/a/b.txt" d))) "hello, share!")
                  (text (funcall fs :read (format nil "~a/a/b.txt" d))))
           (flet ((part (pos n) (destructuring-bind (bytes start end) (funcall fs :read-part (format nil "~a/a/b.txt" d) pos n) (text (subseq bytes start end)))))
             (check "it reads by parts" (funcall fs :parts (format nil "~a/a/b.txt" d)))
             (check "a part" (string= (part 7 3) "share!") (part 7 3))
             (check "a part from the one kept" (string= (part 9 100) "are!"))
             (check "a part before it" (string= (part 0 4) "hello, share!"))
             (check "none at the end" (string= (part 13 4) ""))
             (funcall fs :write-byte (format nil "~a/a/b.txt" d) 0 (char-code #\j))
             (check "a write is seen in the next part" (string= (part 0 4) "jello, share!"))
             (funcall fs :write-byte (format nil "~a/a/b.txt" d) 0 (char-code #\h)))
           (check "mtime is seconds since 1970, about now"
                  (< (abs (- (funcall fs :mtime (format nil "~a/a/b.txt" d))
                             (- (get-universal-time) (encode-universal-time 0 0 0 1 1 1970 0))))
                     600))
           (check "mkdir" (eql 0 (funcall fs :mkdir (format nil "~a/c/d" d))))
           (check "readdir" (equal (funcall fs :readdir d) '("a" "c")) (funcall fs :readdir d))
           (check "readdir of a file signals" (handler-case (progn (funcall fs :readdir (format nil "~a/a/b.txt" d)) nil) (error () t)))
           (check "rename" (eql 0 (funcall fs :rename (format nil "~a/a/b.txt" d) (format nil "~a/c/e.txt" d))))
           (check "renamed: gone from a, in c"
                  (and (equal (funcall fs :readdir (format nil "~a/a" d)) '())
                       (equal (funcall fs :readdir (format nil "~a/c" d)) '("d" "e.txt"))))
           (check "the contents moved" (string= (text (funcall fs :read (format nil "~a/c/e.txt" d))) "hello, share!"))
           (check "unlink" (eql 0 (funcall fs :unlink (format nil "~a/c/e.txt" d))))
           (check "unlink of nothing is -1" (eql -1 (funcall fs :unlink (format nil "~a/c/e.txt" d))))
           (check "size of nothing is -1" (eql -1 (funcall fs :size (format nil "~a/c/e.txt" d))))
           (funcall close)
           (check "after close, the next operation connects again" (funcall fs :dir-p (format nil "~a/c" d))))
      (dolist (p (list (format nil "~a/c/d" d) (format nil "~a/c" d) (format nil "~a/a" d) d))
        (ignore-errors
         (let ((s (smb:smb-connect (env "SMB_HOST" "127.0.0.1") :port (parse-integer (env "SMB_PORT" "4450"))
                                   :user (env "SMB_USER" "cl-smb") :password (env "SMB_PASSWORD" "hunter2")
                                   :share (env "SMB_SHARE" "Public"))))
           (unwind-protect (smb:smb-rmdir s p) (smb:smb-disconnect s)))))
      (funcall close))))

(format t "~&~d checks, ~d failed~%" *checks* *fails*)
(sb-ext:exit :code (if (zerop *fails*) 0 1))
