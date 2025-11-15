;; obalt-authorization-mesh

;; Error code definitions for operation failures
(define-constant ERR_ENTRY_MISSING (err u401))
(define-constant ERR_ENTRY_DUPLICATE (err u402))
(define-constant ERR_TEXT_INVALID (err u403))
(define-constant ERR_NUMBER_INVALID (err u404))
(define-constant ERR_UNAUTHORIZED_ACTION (err u405))
(define-constant ERR_PARAM_MALFORMED (err u406))
(define-constant ERR_FEATURE_LOCKED (err u407))
(define-constant ERR_ACCESS_FORBIDDEN (err u408))
(define-constant ERR_AUTH_MISSING (err u409))
(define-constant ERR_PRINCIPAL_MALFORMED (err u410))
(define-constant ERR_ENTITY_EXISTS (err u411))
(define-constant ERR_VAULT_EMPTY (err u412))

;; Control principal definition
(define-constant PROTOCOL_CONTROLLER tx-sender)

;; Counter for sequential entity identification
(define-data-var entity-id-counter uint u0)

;; Core storage mapping for entity data
(define-map entity-vault
  { entity-id: uint }
  {
    entity-label: (string-ascii 64),
    owner-address: principal,
    value-metric: uint,
    creation-timestamp: uint,
    location-tag: (string-ascii 32),
    supplementary-info: (string-ascii 128),
    descriptor-array: (list 10 (string-ascii 32))
  }
)

;; Permission tracking for entity access
(define-map permission-ledger
  { entity-id: uint, delegated-address: principal }
  { 
    permission-active: bool,
    granter-address: principal,
    grant-timestamp: uint
  }
)

;; User reference tracking storage
(define-map reference-tracker
  { user-address: principal, entity-id: uint }
  {
    reference-timestamp: uint,
    update-timestamp: uint
  }
)

;; Helper function for descriptor validation
(define-private (check-descriptor-validity (descriptor-item (string-ascii 32)))
  (and 
    (> (len descriptor-item) u0)
    (< (len descriptor-item) u33)
  )
)

;; Helper function for descriptor array validation
(define-private (check-descriptor-array (descriptor-list (list 10 (string-ascii 32))))
  (and
    (> (len descriptor-list) u0)
    (<= (len descriptor-list) u10)
    (is-eq (len (filter check-descriptor-validity descriptor-list)) (len descriptor-list))
  )
)

;; Helper function to validate principal addresses
(define-private (check-address-validity (address-input principal))
  (not (is-eq address-input 'ST000000000000000000002AMW42H))
)

;; Helper function to confirm entity presence
(define-private (confirm-entity-presence (entity-id uint))
  (is-some (map-get? entity-vault { entity-id: entity-id }))
)

;; Helper function to verify ownership
(define-private (confirm-ownership (entity-id uint) (address-input principal))
  (match (map-get? entity-vault { entity-id: entity-id })
    entity-data (is-eq (get owner-address entity-data) address-input)
    false
  )
)

;; Helper function to extract value metric
(define-private (extract-value-metric (entity-id uint))
  (default-to u0 
    (get value-metric 
      (map-get? entity-vault { entity-id: entity-id })
    )
  )
)

;; Helper function to verify permissions
(define-private (confirm-permission (entity-id uint) (address-input principal))
  (match (map-get? permission-ledger { entity-id: entity-id, delegated-address: address-input })
    permission-data (get permission-active permission-data)
    false
  )
)

;; Helper function to check reference status
(define-private (confirm-reference-exists (entity-id uint) (address-input principal))
  (is-some (map-get? reference-tracker { user-address: address-input, entity-id: entity-id }))
)

;; Read-only function to check permissions
(define-read-only (fetch-permission-state (entity-id uint) (address-input principal))
  (ok (confirm-permission entity-id address-input))
)

;; Read-only function for reference status
(define-read-only (fetch-reference-state (entity-id uint))
  (ok (confirm-reference-exists entity-id tx-sender))
)

;; Public function to create new entity
(define-public (create-entity (label-input (string-ascii 64)) (metric-input uint) (location-input (string-ascii 32)) 
                                  (info-input (string-ascii 128)) (descriptors-input (list 10 (string-ascii 32))))
  (let
    (
      (new-entity-id (+ (var-get entity-id-counter) u1))
    )
    (asserts! (> (len label-input) u0) ERR_TEXT_INVALID)
    (asserts! (< (len label-input) u65) ERR_TEXT_INVALID)
    (asserts! (> metric-input u0) ERR_NUMBER_INVALID)
    (asserts! (< metric-input u1000000000) ERR_NUMBER_INVALID)
    (asserts! (> (len location-input) u0) ERR_PARAM_MALFORMED)
    (asserts! (< (len location-input) u33) ERR_PARAM_MALFORMED)
    (asserts! (> (len info-input) u0) ERR_TEXT_INVALID)
    (asserts! (< (len info-input) u129) ERR_TEXT_INVALID)
    (asserts! (check-descriptor-array descriptors-input) ERR_TEXT_INVALID)

    (map-insert entity-vault
      { entity-id: new-entity-id }
      {
        entity-label: label-input,
        owner-address: tx-sender,
        value-metric: metric-input,
        creation-timestamp: block-height,
        location-tag: location-input,
        supplementary-info: info-input,
        descriptor-array: descriptors-input
      }
    )

    (map-insert permission-ledger
      { entity-id: new-entity-id, delegated-address: tx-sender }
      { 
        permission-active: true,
        granter-address: tx-sender,
        grant-timestamp: block-height
      }
    )
    (var-set entity-id-counter new-entity-id)
    (ok new-entity-id)
  )
)

;; Public function to update entity details
(define-public (update-entity (entity-id uint) (new-label (string-ascii 64)) (new-metric uint) 
                                  (new-location (string-ascii 32)) (new-info (string-ascii 128)) 
                                  (new-descriptors (list 10 (string-ascii 32))))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get owner-address entity-data) tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len new-label) u0) ERR_TEXT_INVALID)
    (asserts! (< (len new-label) u65) ERR_TEXT_INVALID)
    (asserts! (> new-metric u0) ERR_NUMBER_INVALID)
    (asserts! (< new-metric u1000000000) ERR_NUMBER_INVALID)
    (asserts! (> (len new-location) u0) ERR_PARAM_MALFORMED)
    (asserts! (< (len new-location) u33) ERR_PARAM_MALFORMED)
    (asserts! (> (len new-info) u0) ERR_TEXT_INVALID)
    (asserts! (< (len new-info) u129) ERR_TEXT_INVALID)
    (asserts! (check-descriptor-array new-descriptors) ERR_TEXT_INVALID)

    (map-set entity-vault
      { entity-id: entity-id }
      (merge entity-data { 
        entity-label: new-label, 
        value-metric: new-metric, 
        location-tag: new-location, 
        supplementary-info: new-info, 
        descriptor-array: new-descriptors 
      })
    )
    (ok true)
  )
)

;; Public function to delete entity
(define-public (delete-entity (entity-id uint))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get owner-address entity-data) tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-delete entity-vault { entity-id: entity-id })
    (ok true)
  )
)

;; Public function to grant access permission
(define-public (grant-access (entity-id uint) (recipient-address principal))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (confirm-ownership entity-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient-address tx-sender)) ERR_AUTH_MISSING)

    (map-set permission-ledger
      { entity-id: entity-id, delegated-address: recipient-address }
      { 
        permission-active: true,
        granter-address: tx-sender,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Public function to revoke access permission
(define-public (revoke-access (entity-id uint) (recipient-address principal))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
      (permission-data (unwrap! (map-get? permission-ledger { entity-id: entity-id, delegated-address: recipient-address }) ERR_UNAUTHORIZED_ACTION))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (confirm-ownership entity-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient-address tx-sender)) ERR_AUTH_MISSING)

    (map-delete permission-ledger { entity-id: entity-id, delegated-address: recipient-address })
    (if (confirm-reference-exists entity-id recipient-address)
      (map-delete reference-tracker { user-address: recipient-address, entity-id: entity-id })
      true
    )
    (ok true)
  )
)

;; Public function to transfer ownership
(define-public (transfer-ownership (entity-id uint) (new-owner-address principal))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (confirm-ownership entity-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-owner-address tx-sender)) ERR_AUTH_MISSING)
    (asserts! (check-address-validity new-owner-address) ERR_PRINCIPAL_MALFORMED)

    (map-set entity-vault
      { entity-id: entity-id }
      (merge entity-data { owner-address: new-owner-address })
    )

    (map-set permission-ledger
      { entity-id: entity-id, delegated-address: new-owner-address }
      {
        permission-active: true,
        granter-address: tx-sender,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Public function to add reference
(define-public (add-reference (entity-id uint))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (confirm-permission entity-id tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (not (confirm-reference-exists entity-id tx-sender)) ERR_ENTITY_EXISTS)

    (map-insert reference-tracker
      { user-address: tx-sender, entity-id: entity-id }
      {
        reference-timestamp: block-height,
        update-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Public function to remove reference
(define-public (remove-reference (entity-id uint))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (confirm-reference-exists entity-id tx-sender) ERR_VAULT_EMPTY)

    (map-delete reference-tracker { user-address: tx-sender, entity-id: entity-id })
    (ok true)
  )
)

;; Public function for verified operation execution
(define-public (execute-verified-action (entity-id uint) (verification-input uint) (action-descriptor (string-ascii 32)))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
      (permission-data (unwrap! (map-get? permission-ledger { entity-id: entity-id, delegated-address: tx-sender }) ERR_ACCESS_FORBIDDEN))
      (hash-computation (+ entity-id block-height (get value-metric entity-data)))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (confirm-permission entity-id tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (> (len action-descriptor) u0) ERR_TEXT_INVALID)
    (asserts! (< (len action-descriptor) u33) ERR_TEXT_INVALID)
    (asserts! (> verification-input u0) ERR_AUTH_MISSING)

    (asserts! (is-eq (mod hash-computation u1000) (mod verification-input u1000)) ERR_AUTH_MISSING)

    (map-set permission-ledger
      { entity-id: entity-id, delegated-address: tx-sender }
      (merge permission-data { grant-timestamp: block-height })
    )

    (ok hash-computation)
  )
)

;; Public function for activity recording
(define-public (log-activity (entity-id uint) (category-label (string-ascii 32)) (details-content (string-ascii 96)))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (confirm-permission entity-id tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (> (len category-label) u0) ERR_TEXT_INVALID)
    (asserts! (< (len category-label) u33) ERR_TEXT_INVALID)
    (asserts! (> (len details-content) u0) ERR_TEXT_INVALID)
    (asserts! (< (len details-content) u97) ERR_TEXT_INVALID)

    (map-set permission-ledger
      { entity-id: entity-id, delegated-address: tx-sender }
      { 
        permission-active: true,
        granter-address: tx-sender,
        grant-timestamp: block-height
      }
    )

    (ok block-height)
  )
)

;; Public function for integrity verification
(define-public (verify-integrity (entity-id uint))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
      (owner-permission (map-get? permission-ledger { entity-id: entity-id, delegated-address: (get owner-address entity-data) }))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (confirm-ownership entity-id tx-sender) ERR_UNAUTHORIZED_ACTION)

    (asserts! (is-some owner-permission) ERR_ACCESS_FORBIDDEN)
    (asserts! (and (> (len (get entity-label entity-data)) u0) (< (len (get entity-label entity-data)) u65)) ERR_TEXT_INVALID)
    (asserts! (and (> (get value-metric entity-data) u0) (< (get value-metric entity-data) u1000000000)) ERR_NUMBER_INVALID)
    (asserts! (and (> (len (get location-tag entity-data)) u0) (< (len (get location-tag entity-data)) u33)) ERR_PARAM_MALFORMED)
    (asserts! (and (> (len (get supplementary-info entity-data)) u0) (< (len (get supplementary-info entity-data)) u129)) ERR_TEXT_INVALID)
    (asserts! (check-descriptor-array (get descriptor-array entity-data)) ERR_TEXT_INVALID)

    (ok true)
  )
)

;; Administrative function for forced ownership transfer
(define-public (admin-force-transfer (entity-id uint) (new-owner-address principal) (reason-text (string-ascii 64)))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_CONTROLLER) ERR_UNAUTHORIZED_ACTION)
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (check-address-validity new-owner-address) ERR_PRINCIPAL_MALFORMED)
    (asserts! (> (len reason-text) u0) ERR_TEXT_INVALID)
    (asserts! (< (len reason-text) u65) ERR_TEXT_INVALID)
    (asserts! (not (is-eq new-owner-address (get owner-address entity-data))) ERR_AUTH_MISSING)

    (map-set entity-vault
      { entity-id: entity-id }
      (merge entity-data { owner-address: new-owner-address })
    )

    (map-set permission-ledger
      { entity-id: entity-id, delegated-address: new-owner-address }
      {
        permission-active: true,
        granter-address: PROTOCOL_CONTROLLER,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Public function to reset permission structure
(define-public (reset-permissions (entity-id uint))
  (let
    (
      (entity-data (unwrap! (map-get? entity-vault { entity-id: entity-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (confirm-entity-presence entity-id) ERR_ENTRY_MISSING)
    (asserts! (confirm-ownership entity-id tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-set permission-ledger
      { entity-id: entity-id, delegated-address: tx-sender }
      { 
        permission-active: true,
        granter-address: tx-sender,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

