;;;; mount.lisp -- a share as a filesystem: one function speaking modus's file protocol.
;;;;
;;;; Modus routes CL's file functions (OPEN, PROBE-FILE, DIRECTORY, LOAD ...) through one
;;;; seam on a machine with no operating system under it: a function of (OP &REST ARGS),
;;;; *CAB-CALL* for the root filesystem, and CAB-MOUNT for one mounted at a directory under it.
;;;; SMB-FILESYSTEM makes such a function for a share, so mounting the share at /Volumes/Pi is
;;;;
;;;;   (modus-int::cab-mount "/Volumes/Pi" (smb:smb-filesystem "10.0.0.1" :share "pi" ...))
;;;;
;;;; and after that the share is files like any other -- a file manager lists it, ASDF loads
;;;; from it.  Nothing here names modus: the function is plain Lisp, mounting it is the host's.
;;;;
;;;; THE PROTOCOL, as the function receives it (PATH from the share's root, "/" for the root):
;;;;   :exists PATH        T or NIL (PATH ending in "/" asks for a directory)
;;;;   :dir-p PATH         T or NIL
;;;;   :size PATH          bytes, -1 for none or a directory
;;;;   :read PATH          the whole file, an octet vector
;;;;   :parts PATH         T: a file may be read by parts, so it need not fit in memory:
;;;;   :read-part PATH POS N  a list (BYTES START END), the file's bytes from POS on being BYTES'
;;;;                       from START below END: some of them, more or fewer than N; none at its end
;;;;   :create PATH        make it empty (and the folders above it); 0
;;;;   :write-byte PATH POS BYTE, :write-bytes PATH POS SEQ START END   bytes written
;;;;   :mkdir PATH         0 (folders above it too)
;;;;   :unlink PATH        0, or -1 when it could not
;;;;   :rename FROM TO     0, or -1 (TO replaced, as rename(2) does)
;;;;   :readdir PATH       the names in a folder; SIGNALS for anything else
;;;;   :mtime PATH         seconds since 1970
;;;;
;;;; ROUND TRIPS are the cost.  A listing is followed by a question about each name in it (a
;;;; folder or a file?  how big?), and every READ of an open file asks for the whole file
;;;; again.  So a folder's listing answers questions about its names for a few seconds, and
;;;; the last file read, or the last part, is kept until it is written or a few seconds pass.  The session is
;;;; made at the first operation, remade once if a request fails on a dead connection, and
;;;; one request at a time goes over it.

(in-package #:cl-smb)

(defvar *smb-fs-fresh-seconds* 3
  "How long a folder's listing, and the last file read, answer for the share.")

(defstruct (smb-fs (:constructor %make-smb-fs))
  connect                      ; () -> a session
  session
  (lock (sb-thread:make-mutex :name "smb-fs"))
  (dirs (make-hash-table :test 'equal))   ; folder -> (time . name->entry table)
  read-path read-bytes (read-at 0)
  part-path part (part-from 0) (part-at 0))       ; the last part: its bytes, where in the file they lie

(defun %fs-now () (get-internal-real-time))
(defun %fs-fresh-p (at)
  (< (- (%fs-now) at) (* *smb-fs-fresh-seconds* internal-time-units-per-second)))

(defun %fs-norm (path)
  "PATH from the share's root, no trailing slash: \"/\" for the root."
  (let* ((p (if (and (plusp (length path)) (char= (char path 0) #\/)) path (concatenate 'string "/" path)))
         (n (length p)))
    (if (and (> n 1) (char= (char p (1- n)) #\/)) (subseq p 0 (1- n)) p)))

(defun %fs-parent (p) (let ((i (position #\/ p :from-end t))) (if (and i (> i 0)) (subseq p 0 i) "/")))
(defun %fs-leaf (p) (subseq p (1+ (or (position #\/ p :from-end t) -1))))

(defun %fs-session (fs)
  (or (smb-fs-session fs) (setf (smb-fs-session fs) (funcall (smb-fs-connect fs)))))

(defun %fs-drop-session (fs)
  (let ((s (smb-fs-session fs)))
    (setf (smb-fs-session fs) nil)
    (when s (ignore-errors (smb-disconnect s)))))

(defun %fs-call (fs fn)
  "FN of the session; once more on a fresh session if the connection failed under it.  An
   SMB-ERROR is the server's answer (no such file, say), so it is not retried."
  (handler-case (funcall fn (%fs-session fs))
    (smb-error (e) (error e))
    (error ()
      (%fs-drop-session fs)
      (funcall fn (%fs-session fs)))))

(defun %fs-forget (fs path)
  "PATH changed: what was kept about it, and about its folder, is stale."
  (remhash (%fs-parent path) (smb-fs-dirs fs))
  (remhash path (smb-fs-dirs fs))
  (when (equal path (smb-fs-read-path fs)) (setf (smb-fs-read-path fs) nil (smb-fs-read-bytes fs) nil))
  (when (equal path (smb-fs-part-path fs)) (setf (smb-fs-part-path fs) nil (smb-fs-part fs) nil)))

(defun %fs-listing (fs dir)
  "DIR's names -> SMB-ENTRY table, from the share or from a fresh enough listing."
  (let ((kept (gethash dir (smb-fs-dirs fs))))
    (if (and kept (%fs-fresh-p (car kept)))
        (cdr kept)
        (let ((table (make-hash-table :test 'equal)))
          (dolist (e (%fs-call fs (lambda (s) (smb-list s dir))))
            (setf (gethash (smb-entry-name e) table) e))
          (setf (gethash dir (smb-fs-dirs fs)) (cons (%fs-now) table))
          table))))

(defun %fs-entry (fs path)
  "PATH's SMB-ENTRY, or NIL.  The root is a folder."
  (if (string= path "/")
      (%make-entry "" t 0 0 #x10)
      (let ((kept (gethash (%fs-parent path) (smb-fs-dirs fs))))
        (if (and kept (%fs-fresh-p (car kept)))
            (values (gethash (%fs-leaf path) (cdr kept)))
            (%fs-call fs (lambda (s) (smb-stat s path)))))))

(defun %fs-mkdirs (fs path)
  (unless (string= path "/")
    (let ((e (%fs-entry fs path)))
      (unless e
        (%fs-mkdirs fs (%fs-parent path))
        (%fs-call fs (lambda (s) (smb-mkdir s path)))
        (%fs-forget fs path)))))

(defun %fs-read (fs path)
  (if (and (equal path (smb-fs-read-path fs)) (%fs-fresh-p (smb-fs-read-at fs)))
      (smb-fs-read-bytes fs)
      (let* ((pieces '()) (total 0))
        (%fs-call fs (lambda (s)
                       (setf pieces '() total 0)
                       (smb-read-file s path (lambda (v) (push v pieces) (incf total (length v))))))
        (let ((out (make-array total :element-type '(unsigned-byte 8))) (at 0))
          (dolist (v (nreverse pieces))
            (replace out v :start1 at) (incf at (length v)))
          (setf (smb-fs-read-path fs) path (smb-fs-read-bytes fs) out (smb-fs-read-at fs) (%fs-now))
          out))))

(defvar *smb-fs-part* (* 1024 1024) "The fewest bytes to ask the share for when a file is read by parts, one after the other.")
(defvar *smb-fs-first-part* (* 64 1024) "The fewest when a read goes somewhere else in the file: it may be all that is wanted there.")

(defun %fs-read-part (fs path pos n)
  "Some of PATH's bytes from POS on, N of them wanted: (BYTES START END)."
  (flet ((kept-p () (and (equal path (smb-fs-part-path fs)) (<= (smb-fs-part-from fs) pos) (< pos (+ (smb-fs-part-from fs) (length (smb-fs-part fs)))))))
    (unless (and (kept-p) (%fs-fresh-p (smb-fs-part-at fs)))
      (let* ((goes-on (and (equal path (smb-fs-part-path fs)) (= pos (+ (smb-fs-part-from fs) (length (smb-fs-part fs))))))
             (n (max n (if goes-on *smb-fs-part* *smb-fs-first-part*)))
             (bytes (%fs-call fs (lambda (s) (smb-read-range s path pos n)))))
        (setf (smb-fs-part-path fs) path (smb-fs-part-from fs) pos (smb-fs-part fs) bytes (smb-fs-part-at fs) (%fs-now))))
    (if (kept-p)
        (list (smb-fs-part fs) (- pos (smb-fs-part-from fs)) (length (smb-fs-part fs)))
        (list (smb-fs-part fs) 0 0))))

(defun %fs-write (fs path pos bytes)
  (%fs-call fs (lambda (s) (smb-write-range s path pos bytes)))
  (%fs-forget fs path)
  (length bytes))

(defun %fs-op (fs op raw args)
  (let ((path (%fs-norm raw)))
    (ecase op
      (:exists (let ((e (%fs-entry fs path)))
                 (and e (or (smb-entry-directory-p e)
                            (not (and (plusp (length raw)) (char= (char raw (1- (length raw))) #\/))))
                      t)))
      (:dir-p (let ((e (%fs-entry fs path))) (and e (smb-entry-directory-p e) t)))
      (:size (let ((e (%fs-entry fs path))) (if (and e (not (smb-entry-directory-p e))) (smb-entry-size e) -1)))
      (:mtime (let ((e (%fs-entry fs path))) (if e (smb-entry-mtime e) 0)))
      (:read (%fs-read fs path))
      (:parts t)
      (:read-part (%fs-read-part fs path (first args) (second args)))
      (:create (%fs-mkdirs fs (%fs-parent path))
       (%fs-call fs (lambda (s) (smb-write-range s path 0 (make-array 0 :element-type '(unsigned-byte 8)) :create t)))
       (%fs-forget fs path)
       0)
      (:write-byte (destructuring-bind (pos byte) args
                     (%fs-write fs path pos (make-array 1 :element-type '(unsigned-byte 8) :initial-element byte))))
      (:write-bytes (destructuring-bind (pos seq start end) args
                      (let ((v (make-array (- end start) :element-type '(unsigned-byte 8))))
                        (replace v seq :start2 start :end2 end)
                        (%fs-write fs path pos v))))
      (:mkdir (handler-case (progn (%fs-mkdirs fs path) 0) (error () -1)))
      (:unlink (prog1 (handler-case (progn (%fs-call fs (lambda (s) (smb-delete s path))) 0) (error () -1))
                 (%fs-forget fs path)))
      (:rename (let ((to (%fs-norm (first args))))
                 (prog1 (handler-case (progn (%fs-call fs (lambda (s) (smb-rename s path to :replace t))) 0)
                          (error () -1))
                   (%fs-forget fs path) (%fs-forget fs to))))
      (:readdir (let ((e (%fs-entry fs path)))
                  (unless (and e (smb-entry-directory-p e)) (error "~a is not a folder on the share" path))
                  (let ((names '()))
                    (maphash (lambda (name e) (declare (ignore e)) (push name names)) (%fs-listing fs path))
                    (sort names #'string<)))))))

(defun smb-filesystem (host &rest connect-args &key share &allow-other-keys)
  "A function speaking modus's file protocol (*CAB-CALL*, CAB-MOUNT) over SHARE on HOST,
   connecting with CONNECT-ARGS (SMB-CONNECT's: :USER :PASSWORD :DOMAIN :PORT) at its first
   use.  A second value closes it: (funcall close) disconnects; the next use connects again."
  (declare (ignore share))
  (let ((fs (%make-smb-fs :connect (lambda () (apply #'smb-connect host connect-args)))))
    (values (lambda (op &rest args)
              (sb-thread:with-recursive-lock ((smb-fs-lock fs))
                (%fs-op fs op (if (stringp (first args)) (first args) "/") (rest args))))
            (lambda ()
              (sb-thread:with-recursive-lock ((smb-fs-lock fs))
                (clrhash (smb-fs-dirs fs))
                (setf (smb-fs-read-path fs) nil (smb-fs-read-bytes fs) nil (smb-fs-part-path fs) nil (smb-fs-part fs) nil)
                (%fs-drop-session fs))
              nil))))
