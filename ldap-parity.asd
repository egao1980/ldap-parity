(defsystem "ldap-parity"
  :version "0.1.1"
  :description "Interop canary: ldap-protocol vs dockerized OpenLDAP"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "ldap-protocol" "0.2.0")
               "usocket"
               "uiop")
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "probe")
               (:file "ber")
               (:file "session")
               (:file "report"))
  :in-order-to ((test-op (test-op "ldap-parity/tests"))))

(defsystem "ldap-parity/tests"
  :depends-on ("ldap-parity" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "live"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "ldap-parity tests failed"))))
