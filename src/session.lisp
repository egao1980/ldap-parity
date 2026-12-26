(in-package #:ldap-parity)

(defun encode-ldap-add-request (&key (message-id 1) dn attributes)
  "AddRequest (APPLICATION 8) using ldap-protocol BER writers."
  (flet ((vals-of (pair)
           (let ((v (cdr pair)))
             (cond
               ((null v) nil)
               ((and (consp v) (consp (car v))) (car v))
               ((listp v) v)
               (t (list v))))))
    (let ((request
            (ldap-protocol:ber-encode-sequence
             (ldap-protocol:ber-encode-octet-string dn)
             (apply #'ldap-protocol:ber-encode-sequence
                    (mapcar
                     (lambda (pair)
                       (ldap-protocol:ber-encode-sequence
                        (ldap-protocol:ber-encode-octet-string (string (car pair)))
                        (apply #'ldap-protocol:ber-encode-set
                               (mapcar (lambda (val)
                                         (ldap-protocol:ber-encode-octet-string
                                          (princ-to-string val)))
                                       (vals-of pair)))))
                     attributes)))))
      ;; AddRequest is an implicitly tagged SEQUENCE, constructed APPLICATION 8.
      (setf (aref request 0) #x68)
      (ldap-protocol:ber-encode-sequence
       (ldap-protocol:ber-encode-integer message-id) request))))

(defun %raise-result (plist)
  (let ((code (or (getf plist :result-code) 80)))
    (unless (zerop code)
      (ldap-protocol:signal-ldap-error
       :result-code code
       :matched-dn (getf plist :matched-dn)
       :diagnostic (getf plist :diagnostic)
       :message (or (getf plist :diagnostic)
                    (format nil "LDAP result ~a" code))))
    plist))

(defun call-with-ldap-connection (fn &key (host *ldap-host*)
                                       (port *ldap-port*))
  (let ((sock (usocket:socket-connect host port
                                      :timeout 2
                                      :element-type '(unsigned-byte 8))))
    (unwind-protect
         (let* ((stream (usocket:socket-stream sock))
                (conn (ldap-protocol:make-ldap-connection
                       :host host :port port :stream stream)))
           (funcall fn conn stream))
      (ignore-errors (usocket:socket-close sock)))))

(defun %run-session (stream dn password base attribute &optional add-dn)
  (let ((id 0) (entries nil))
    (flet ((send (encoder &rest args)
             (write-sequence (apply encoder :message-id (incf id) args) stream)
             (finish-output stream))
           (receive (&rest expected)
             (let ((msg (decode-ldap-message (read-ldap-pdu stream))))
               (unless (and (eql id (getf msg :message-id))
                            (member (getf msg :op) expected))
                 (error 'ldap-protocol:ldap-protocol-error
                        :message (format nil "unexpected ~s for request ~d"
                                         (getf msg :op) id)))
               msg)))
      (send #'ldap-protocol:encode-ldap-bind-request :name dn :password password)
      (%raise-result (receive :bind-response))
      (send #'ldap-protocol:encode-ldap-search-request
            :base base :scope :sub :filter (list '* attribute))
      (loop for msg = (receive :search-entry :search-done)
            while (eq :search-entry (getf msg :op))
            do (push msg entries)
            finally (%raise-result msg))
      (when add-dn
        (send #'encode-ldap-add-request :dn add-dn
                                        :attributes '(("objectClass" "inetOrgPerson")
                                                      ("cn" "canary")
                                                      ("sn" "Parity")))
        (%raise-result (receive :add-response)))
      (send #'ldap-protocol:encode-ldap-unbind-request)
      (nreverse entries))))

(defun ldap-bind-search-add (&key (host *ldap-host*)
                               (port *ldap-port*)
                               (dn nil)
                               (password nil)
                               (base nil))
  "Bind + subtree search + add via ldap-protocol request encoders.
   → plist (:entries … :added dn)."
  (let ((dn (or dn (%env "LDAP_PARITY_BIND_DN" "cn=admin,dc=example,dc=com")))
        (password (or password (%env "LDAP_PARITY_PASSWORD" "admin")))
        (base (or base (%env "LDAP_PARITY_BASE" "dc=example,dc=com"))))
    (call-with-ldap-connection
     (lambda (conn stream)
       (declare (ignore conn))
       (let* ((ou (%env "LDAP_PARITY_PEOPLE" "dc=example,dc=com"))
              (new-dn (format nil "cn=canary-~d,~a" (get-universal-time) ou)))
         (list :entries (%run-session stream dn password base "objectClass" new-dn)
               :added new-dn)))
     :host host :port port)))

(defun search-samaccountname (&key (host *ldap-host*)
                                (port *ldap-port*)
                                (base nil))
  "Optional AD-schema fixture: search for sAMAccountName. Empty → skip."
  (let ((dn (%env "LDAP_PARITY_BIND_DN" "cn=admin,dc=example,dc=com"))
        (password (%env "LDAP_PARITY_PASSWORD" "admin"))
        (base (or base (%env "LDAP_PARITY_BASE" "dc=example,dc=com"))))
    (call-with-ldap-connection
     (lambda (conn stream)
       (declare (ignore conn))
       (%run-session stream dn password base "sAMAccountName"))
     :host host :port port)))
