;; synapses-health-layer
;; System authorization principals
(define-constant PRIMARY_AUTHORITY contract-caller)
(define-constant CHAIN_INITIATOR tx-sender)
;; Global state variables for system tracking
(define-data-var record-sequence-number uint u0)
(define-data-var network-operational-state bool true)
(define-data-var maintenance-flag bool false)

;; Error code definitions for operation failures
(define-constant ERR_AUTHORITY_REQUIRED (err u400))
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_DATA_COLLISION (err u402))
(define-constant ERR_LENGTH_CONSTRAINT (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u405))
(define-constant ERR_INVALID_PRACTITIONER (err u406))
(define-constant ERR_CATEGORY_ERROR (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_CHAIN_ERROR (err u409))

;; Operation logging for audit compliance
(define-map operation-log
  { log-entry-id: uint }
  {
    target-record: uint,
    action-descriptor: (string-ascii 32),
    actor-principal: principal,
    execution-time: uint,
    completion-status: bool
  }
)


;; Access control permission mapping structure
(define-map authorization-matrix
  { record-key: uint, entity-principal: principal }
  { 
    access-enabled: bool,
    clearance-tier: uint,
    validity-until-block: uint
  }
)

;; Practitioner credential verification map
(define-map practitioner-credentials
  { provider-principal: principal }
  {
    active-license: bool,
    specialty-identifiers: (list 5 (string-ascii 16)),
    certifying-body: principal,
    credential-valid-until: uint
  }
)

;; Primary medical record storage structure
(define-map medical-record-store
  { record-key: uint }
  {
    subject-identifier: (string-ascii 64),
    authority-principal: principal,
    data-size-bytes: uint,
    chain-timestamp: uint,
    clinical-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32)),
    urgency-rating: uint,
    verification-hash: uint
  }
)

;; Validation function for priority values
(define-private (check-urgency-bounds (urgency-value uint))
  (and (>= urgency-value u1) (<= urgency-value u5))
)

;; Hash generation for data verification
(define-private (compute-verification-hash (subject-name (string-ascii 64)) (size-value uint))
  (+ (len subject-name) size-value)
)

;; Category tag validation logic
(define-private (validate-classification-tag (tag-element (string-ascii 32)))
  (and 
    (>= (len tag-element) u1)
    (<= (len tag-element) u32)
    (not (is-eq tag-element ""))
  )
)

;; Accumulator for category validation fold
(define-private (category-check-accumulator (tag (string-ascii 32)) (valid-state bool))
  (and valid-state (validate-classification-tag tag))
)

;; Record existence verification helper
(define-private (confirm-record-exists (record-key uint))
  (begin
    (asserts! (> record-key u0) false)
    (is-some (map-get? medical-record-store { record-key: record-key }))
  )
)

;; Authority verification with credential check
(define-private (validate-authority-rights (record-key uint) (provider principal))
  (let
    (
      (record-info (map-get? medical-record-store { record-key: record-key }))
    )
    (match record-info
      stored-data 
        (and 
          (is-eq (get authority-principal stored-data) provider)
          (is-some (map-get? practitioner-credentials { provider-principal: provider }))
        )
      false
    )
  )
)

;; Time-bound permission verification
(define-private (check-time-based-access (record-key uint) (requester principal))
  (let
    (
      (access-info (map-get? authorization-matrix 
        { record-key: record-key, entity-principal: requester }))
    )
    (match access-info
      permission-data
        (and 
          (get access-enabled permission-data)
          (> (get validity-until-block permission-data) block-height)
        )
      false
    )
  )
)

;; Data size calculation utility
(define-private (compute-record-metrics (record-key uint))
  (let
    (
      (record-info (map-get? medical-record-store { record-key: record-key }))
    )
    (match record-info
      stored-record (get data-size-bytes stored-record)
      u0
    )
  )
)

;; Public function for creating new medical records
(define-public (register-medical-entry 
  (subject-name (string-ascii 64))
  (clinical-data (string-ascii 128))
  (category-list (list 10 (string-ascii 32)))
  (urgency-tier uint))
  (let
    (
      (next-record-id (+ (var-get record-sequence-number) u1))
      (timestamp-now block-height)
      (total-data-size (+ (len subject-name) (len clinical-data)))
      (provider-check (map-get? practitioner-credentials { provider-principal: tx-sender }))
    )
    ;; System state validation
    (asserts! (var-get network-operational-state) ERR_CHAIN_ERROR)
    (asserts! (not (var-get maintenance-flag)) ERR_AUTHORITY_REQUIRED)
    (asserts! (is-some provider-check) ERR_INVALID_PRACTITIONER)

    ;; Subject name validation
    (asserts! (and (>= (len subject-name) u3) (<= (len subject-name) u64)) ERR_LENGTH_CONSTRAINT)
    (asserts! (not (is-eq subject-name "")) ERR_LENGTH_CONSTRAINT)

    ;; Clinical data validation
    (asserts! (and (>= (len clinical-data) u5) (<= (len clinical-data) u128)) ERR_LENGTH_CONSTRAINT)
    (asserts! (not (is-eq clinical-data "")) ERR_LENGTH_CONSTRAINT)

    ;; Category list validation
    (asserts! (> (len category-list) u0) ERR_CATEGORY_ERROR)
    (asserts! (fold category-check-accumulator category-list true) ERR_CATEGORY_ERROR)

    ;; Urgency validation
    (asserts! (check-urgency-bounds urgency-tier) ERR_VALUE_OUT_OF_RANGE)

    ;; Size constraint enforcement
    (asserts! (<= total-data-size u1000) ERR_VALUE_OUT_OF_RANGE)

    ;; Audit log entry
    (map-insert operation-log
      { log-entry-id: next-record-id }
      {
        target-record: next-record-id,
        action-descriptor: "RECORD_CREATION",
        actor-principal: tx-sender,
        execution-time: timestamp-now,
        completion-status: true
      }
    )

    ;; Increment counter
    (var-set record-sequence-number next-record-id)

    (ok next-record-id)
  )
)

;; Public function for transferring record authority
(define-public (reassign-record-authority (record-key uint) (new-authority principal))
  (let
    (
      (current-record (unwrap! (map-get? medical-record-store { record-key: record-key }) ERR_RECORD_NOT_FOUND))
      (timestamp-now block-height)
    )
    ;; Validation checks
    (asserts! (confirm-record-exists record-key) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get authority-principal current-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (var-get network-operational-state) ERR_CHAIN_ERROR)

    ;; Execute authority transfer
    (map-set medical-record-store
      { record-key: record-key }
      (merge current-record { authority-principal: new-authority })
    )

    ;; Log transfer operation
    (map-insert operation-log
      { log-entry-id: (+ record-key u1000000) }
      {
        target-record: record-key,
        action-descriptor: "CUSTODIANSHIP_TRANSFER",
        actor-principal: tx-sender,
        execution-time: timestamp-now,
        completion-status: true
      }
    )

    (ok true)
  )
)

;; Public function for emergency access override
(define-public (activate-emergency-protocol 
  (record-key uint) 
  (emergency-provider principal)
  (justification-text (string-ascii 64))
  (access-duration uint))
  (let
    (
      (target-record (unwrap! (map-get? medical-record-store { record-key: record-key }) ERR_RECORD_NOT_FOUND))
      (provider-data (unwrap! (map-get? practitioner-credentials { provider-principal: emergency-provider }) ERR_INVALID_PRACTITIONER))
      (timestamp-now block-height)
      (expiry-block (+ block-height access-duration))
      (emergency-log-id (+ record-key u3000000))
      (original-authority (get authority-principal target-record))
    )
    ;; System state checks
    (asserts! (var-get network-operational-state) ERR_CHAIN_ERROR)
    (asserts! (not (var-get maintenance-flag)) ERR_AUTHORITY_REQUIRED)

    ;; Record existence check
    (asserts! (confirm-record-exists record-key) ERR_RECORD_NOT_FOUND)

    ;; Provider credential validation
    (asserts! (get active-license provider-data) ERR_INVALID_PRACTITIONER)
    (asserts! (> (get credential-valid-until provider-data) block-height) ERR_INVALID_PRACTITIONER)

    ;; Justification validation
    (asserts! (and (>= (len justification-text) u10) (<= (len justification-text) u64)) ERR_LENGTH_CONSTRAINT)
    (asserts! (not (is-eq justification-text "")) ERR_LENGTH_CONSTRAINT)

    ;; Duration validation
    (asserts! (and (>= access-duration u144) (<= access-duration u1440)) ERR_VALUE_OUT_OF_RANGE)

    ;; Self-override prevention
    (asserts! (not (is-eq tx-sender original-authority)) ERR_UNAUTHORIZED_ACCESS)

    ;; Create audit trail
    (map-insert operation-log
      { log-entry-id: emergency-log-id }
      {
        target-record: record-key,
        action-descriptor: "EMERGENCY_OVERRIDE",
        actor-principal: tx-sender,
        execution-time: timestamp-now,
        completion-status: true
      }
    )

    ;; Return confirmation details
    (ok {
      emergency-access-granted: true,
      authorized-medical-authority: emergency-provider,
      access-expiration-block: expiry-block,
      original-responsible-authority: original-authority,
      emergency-timestamp: timestamp-now,
      override-operation-id: emergency-log-id
    })
  )
)

