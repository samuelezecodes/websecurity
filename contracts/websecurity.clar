;; Advanced Web Security Registry

;; Error codes
(define-constant ERR_UNAUTHORIZED_ACCESS (err u100))
(define-constant ERR_DOMAIN_ALREADY_REGISTERED (err u101))
(define-constant ERR_DOMAIN_NOT_FOUND (err u102))
(define-constant ERR_SYSTEM_SUSPENDED (err u103))
(define-constant ERR_INSUFFICIENT_STAKE (err u104))
(define-constant ERR_VALIDATION_TIMEOUT (err u105))
(define-constant ERR_THRESHOLD_EXCEEDED (err u106))
(define-constant ERR_TIMING_VIOLATION (err u107))
(define-constant ERR_MALFORMED_DOMAIN_ID (err u400))
(define-constant ERR_INVALID_CREDENTIAL (err u401))
(define-constant ERR_INSUFFICIENT_PROOF (err u402))
(define-constant ERR_INVALID_RISK_LEVEL (err u403))
(define-constant ERR_INVALID_SHIELD_LEVEL (err u404))
(define-constant ERR_INVALID_GUARDIAN_ADDRESS (err u405))

;; System constants
(define-constant VALIDATION_TIMEOUT_SECONDS u86400) ;; 24 hours in seconds
(define-constant REQUIRED_STAKE_AMOUNT u1000000) ;; in microSTX
(define-constant REQUIRED_SENTINEL_REPUTATION u50)
(define-constant MAX_PROOF_STRING_LENGTH u500)

;; Input validation functions
(define-private (validate-domain-identifier (domain_address (string-ascii 255)))
    (begin
        (asserts! (>= (len domain_address) u3) (err "Domain address too short"))
        (asserts! (<= (len domain_address) u255) (err "Domain address too long"))
        (asserts! (is-eq (index-of domain_address ".") none) (err "Invalid character: ."))
        (asserts! (is-eq (index-of domain_address "/") none) (err "Invalid character: /"))
        (asserts! (is-eq (index-of domain_address " ") none) (err "Invalid character: space"))
        (ok true)))

(define-private (validate-shield-credential (security_credential (string-ascii 50)))
    (begin
        (asserts! (>= (len security_credential) u5) (err "Credential too short"))
        (asserts! (<= (len security_credential) u50) (err "Credential too long"))
        (asserts! (is-eq (index-of security_credential "<") none) (err "Invalid character: <"))
        (asserts! (is-eq (index-of security_credential ">") none) (err "Invalid character: >"))
        (ok true)))

(define-private (validate-threat-proof (threat_documentation (string-ascii 500)))
    (begin
        (asserts! (>= (len threat_documentation) u10) (err "Proof documentation too short"))
        (asserts! (<= (len threat_documentation) u500) (err "Proof documentation too long"))
        (asserts! (is-eq (index-of threat_documentation "<") none) (err "Invalid character: <"))
        (asserts! (is-eq (index-of threat_documentation ">") none) (err "Invalid character: >"))
        (ok true)))

(define-private (validate-risk-severity (threat_severity uint))
    (begin
        (asserts! (>= threat_severity u1) (err "Risk severity too low"))
        (asserts! (<= threat_severity u100) (err "Risk severity too high"))
        (ok true)))

(define-private (validate-shield-level (defense_level uint))
    (begin
        (asserts! (>= defense_level u1) (err "Shield level too low"))
        (asserts! (<= defense_level u10) (err "Shield level too high"))
        (ok true)))

;; Administrative state variables
(define-data-var system_guardian principal tx-sender)
(define-data-var domain_registration_fee uint u100)
(define-data-var required_threat_confirmations uint u5)
(define-data-var global_shield_level uint u1)
(define-data-var system_suspended bool false)

;; Primary data structures
(define-map registered_secure_domains
    {domain_address: (string-ascii 255)}
    {
        domain_owner: principal,
        defense_level: (string-ascii 20),
        registration_timestamp: uint,
        threat_risk_score: uint,
        total_threat_incidents: uint,
        locked_stake: uint,
        last_shield_audit_timestamp: uint,
        security_credential: (string-ascii 50)
    })

(define-map threat_incident_logs
    {domain_address: (string-ascii 255)}
    {
        reporter_principal: principal,
        incident_timestamp: uint,
        threat_documentation: (string-ascii 500),
        log_status: (string-ascii 20),
        threat_severity: uint,
        affected_count: uint
    })

(define-map sentinel_domain_tracking
    {sentinel_principal: principal, tracked_domain: (string-ascii 255)}
    {
        log_count: uint,
        last_log_timestamp: uint,
        trust_rating: uint,
        staked_balance: uint,
        verified_logs: uint
    })

(define-map domain_audit_records
    {domain_address: (string-ascii 255)}
    {
        audit_frequency: uint,
        last_audit_timestamp: uint,
        auditor_principal: principal,
        audit_rating: uint,
        compliance_state: (string-ascii 50)
    })

(define-map shield_sentinel_registry
    {sentinel_principal: principal}
    {
        staked_balance: uint,
        completed_validations: uint,
        reputation_rating: uint,
        last_active_timestamp: uint,
        operational_status: (string-ascii 20)
    })

;; Query functions
(define-read-only (get-domain-shield-info (domain_address (string-ascii 255)))
    (match (map-get? registered_secure_domains {domain_address: domain_address})
        domain_data (ok domain_data)
        (err ERR_DOMAIN_NOT_FOUND)))

(define-read-only (has-reported-threats (domain_address (string-ascii 255)))
    (is-some (map-get? threat_incident_logs {domain_address: domain_address})))

(define-read-only (get-sentinel-reputation (sentinel_principal principal))
    (match (map-get? sentinel_domain_tracking {sentinel_principal: sentinel_principal, tracked_domain: ""})
        sentinel_data (get trust_rating sentinel_data)
        u0))

;; Core operations
(define-public (register-shield-domain 
    (domain_address (string-ascii 255))
    (security_credential (string-ascii 50)))
    (let (
        (current_timestamp (unwrap-panic (get-block-info? time (- block-height u1))))
        (required_shield_deposit (* REQUIRED_STAKE_AMOUNT (var-get global_shield_level))))
        
        ;; Input validation
        (asserts! (is-ok (validate-domain-identifier domain_address)) ERR_MALFORMED_DOMAIN_ID)
        (asserts! (is-ok (validate-shield-credential security_credential)) ERR_INVALID_CREDENTIAL)
        (asserts! (is-eq tx-sender (var-get system_guardian)) ERR_UNAUTHORIZED_ACCESS)
        (asserts! (>= (stx-get-balance tx-sender) required_shield_deposit) ERR_INSUFFICIENT_STAKE)
        
        (match (map-get? registered_secure_domains {domain_address: domain_address})
            existing_domain ERR_DOMAIN_ALREADY_REGISTERED
            (begin
                (try! (stx-transfer? required_shield_deposit tx-sender (as-contract tx-sender)))
                (map-set registered_secure_domains
                    {domain_address: domain_address}
                    {
                        domain_owner: tx-sender,
                        defense_level: "fortified",
                        registration_timestamp: current_timestamp,
                        threat_risk_score: u0,
                        total_threat_incidents: u0,
                        locked_stake: required_shield_deposit,
                        last_shield_audit_timestamp: current_timestamp,
                        security_credential: security_credential
                    })
                (ok true)))))

(define-public (submit-threat-report 
    (domain_address (string-ascii 255)) 
    (threat_documentation (string-ascii 500))
    (threat_severity uint))
    (let (
        (current_timestamp (unwrap-panic (get-block-info? time (- block-height u1))))
        (sentinel_data (default-to 
            {log_count: u0, last_log_timestamp: u0, trust_rating: u0, staked_balance: u0, verified_logs: u0}
            (map-get? sentinel_domain_tracking {sentinel_principal: tx-sender, tracked_domain: domain_address}))))
        
        ;; Input validation
        (asserts! (is-ok (validate-domain-identifier domain_address)) ERR_MALFORMED_DOMAIN_ID)
        (asserts! (is-ok (validate-threat-proof threat_documentation)) ERR_INSUFFICIENT_PROOF)
        (asserts! (is-ok (validate-risk-severity threat_severity)) ERR_INVALID_RISK_LEVEL)
        (asserts! (not (var-get system_suspended)) ERR_SYSTEM_SUSPENDED)
        (asserts! (>= (get trust_rating sentinel_data) REQUIRED_SENTINEL_REPUTATION) ERR_INSUFFICIENT_STAKE)
        (asserts! (> (- current_timestamp (get last_log_timestamp sentinel_data)) VALIDATION_TIMEOUT_SECONDS) ERR_VALIDATION_TIMEOUT)
        
        (map-set threat_incident_logs
            {domain_address: domain_address}
            {
                reporter_principal: tx-sender,
                incident_timestamp: current_timestamp,
                threat_documentation: threat_documentation,
                log_status: "under_review",
                threat_severity: threat_severity,
                affected_count: u1
            })
        
        (map-set sentinel_domain_tracking
            {sentinel_principal: tx-sender, tracked_domain: domain_address}
            {
                log_count: (+ (get log_count sentinel_data) u1),
                last_log_timestamp: current_timestamp,
                trust_rating: (+ (get trust_rating sentinel_data) u5),
                staked_balance: (get staked_balance sentinel_data),
                verified_logs: (get verified_logs sentinel_data)
            })
        (ok true)))

(define-private (update-domain-risk-rating (domain_address (string-ascii 255)) (risk_adjustment int))
    (begin 
        (asserts! (is-ok (validate-domain-identifier domain_address)) ERR_MALFORMED_DOMAIN_ID)
        (match (map-get? registered_secure_domains {domain_address: domain_address})
            domain_data 
                (begin
                    (map-set registered_secure_domains
                        {domain_address: domain_address}
                        (merge domain_data {
                            threat_risk_score: (+ (get threat_risk_score domain_data) 
                                (if (> risk_adjustment 0) 
                                    (to-uint risk_adjustment)
                                    u0))
                        }))
                    (ok true))
            ERR_DOMAIN_NOT_FOUND)))

(define-public (verify-threat-report 
    (domain_address (string-ascii 255))
    (is_validated bool))
    (let (
        (current_timestamp (unwrap-panic (get-block-info? time (- block-height u1))))
        (sentinel_data (unwrap! (map-get? shield_sentinel_registry {sentinel_principal: tx-sender}) ERR_UNAUTHORIZED_ACCESS)))
        
        (asserts! (is-ok (validate-domain-identifier domain_address)) ERR_MALFORMED_DOMAIN_ID)
        (asserts! (>= (get staked_balance sentinel_data) REQUIRED_STAKE_AMOUNT) ERR_INSUFFICIENT_STAKE)
        
        (map-set shield_sentinel_registry
            {sentinel_principal: tx-sender}
            (merge sentinel_data {
                completed_validations: (+ (get completed_validations sentinel_data) u1),
                last_active_timestamp: current_timestamp
            }))
        (if is_validated
            (update-domain-risk-rating domain_address 10)
            (update-domain-risk-rating domain_address -5))))

(define-public (register-shield-sentinel (stake_amount uint))
    (let (
        (current_timestamp (unwrap-panic (get-block-info? time (- block-height u1)))))
        (asserts! (>= stake_amount REQUIRED_STAKE_AMOUNT) ERR_INSUFFICIENT_STAKE)
        (asserts! (>= (stx-get-balance tx-sender) stake_amount) ERR_INSUFFICIENT_STAKE)
        
        (map-set shield_sentinel_registry
            {sentinel_principal: tx-sender}
            {
                staked_balance: stake_amount,
                completed_validations: u0,
                reputation_rating: u100,
                last_active_timestamp: current_timestamp,
                operational_status: "operational"
            })
        (unwrap! (stx-transfer? stake_amount tx-sender (as-contract tx-sender))
                 ERR_INSUFFICIENT_STAKE)
        (ok true)))

;; System management functions
(define-public (update-shield-level (new_defense_level uint))
    (begin
        (asserts! (is-ok (validate-shield-level new_defense_level)) ERR_INVALID_SHIELD_LEVEL)
        (asserts! (is-eq tx-sender (var-get system_guardian)) ERR_UNAUTHORIZED_ACCESS)
        (var-set global_shield_level new_defense_level)
        (ok true)))

(define-public (set-system_suspension (suspension_state bool))
    (begin
        (asserts! (is-eq tx-sender (var-get system_guardian)) ERR_UNAUTHORIZED_ACCESS)
        (var-set system_suspended suspension_state)
        (ok true)))

(define-public (transfer_guardian_authority (new_guardian principal))
    (begin
        (asserts! (is-eq tx-sender (var-get system_guardian)) ERR_UNAUTHORIZED_ACCESS)
        (asserts! (not (is-eq new_guardian 'SP000000000000000000002Q6VF78)) ERR_INVALID_GUARDIAN_ADDRESS)
        (var-set system_guardian new_guardian)
        (ok true)))

;; System initialization
(define-public (initialize-vanguard-system (guardian_address principal))
    (begin
        (asserts! (is-eq tx-sender (var-get system_guardian)) ERR_UNAUTHORIZED_ACCESS)
        (asserts! (not (is-eq guardian_address 'SP000000000000000000002Q6VF78)) ERR_INVALID_GUARDIAN_ADDRESS)
        (var-set system_guardian guardian_address)
        (var-set global_shield_level u1)
        (var-set system_suspended false)
        (ok true)))