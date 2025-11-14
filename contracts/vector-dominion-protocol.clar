;; vector-dominion-schema

;; Protocol administrator
(define-constant PROTOCOL_ADMINISTRATOR tx-sender)

;; Sequential resource identifier tracker
(define-data-var resource-sequence-id uint u0)

;; Primary resource storage structure
(define-map resource-registry
  { resource-id: uint }
  {
    resource-name: (string-ascii 64),
    principal-owner: principal,
    numeric-weight: uint,
    block-registered: uint,
    geo-marker: (string-ascii 32),
    metadata-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Access control registry for resource permissions
(define-map access-control-ledger
  { resource-id: uint, authorized-principal: principal }
  { 
    access-granted: bool,
    permission-grantor: principal,
    timestamp-granted: uint
  }
)

;; User bookmark tracking system
(define-map user-bookmark-registry
  { principal-user: principal, resource-id: uint }
  {
    timestamp-bookmarked: uint,
    timestamp-modified: uint
  }
)

;; Error response codes
(define-constant ERR_RESOURCE_NOT_FOUND (err u401))
(define-constant ERR_RESOURCE_DUPLICATE (err u402))
(define-constant ERR_STRING_VALIDATION_FAILED (err u403))
(define-constant ERR_NUMERIC_BOUNDS_EXCEEDED (err u404))
(define-constant ERR_CALLER_NOT_AUTHORIZED (err u405))
(define-constant ERR_PARAMETER_INVALID (err u406))
(define-constant ERR_FUNCTIONALITY_DISABLED (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_AUTHENTICATION_FAILED (err u409))
(define-constant ERR_PRINCIPAL_INVALID (err u410))
(define-constant ERR_DUPLICATE_ENTRY (err u411))
(define-constant ERR_COLLECTION_EMPTY (err u412))

;; Removes resource entry from registry
(define-public (remove-resource-entry (resource-id uint))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (is-eq (get principal-owner resource-record) tx-sender) ERR_CALLER_NOT_AUTHORIZED)

    (map-delete resource-registry { resource-id: resource-id })
    (ok true)
  )
)

;; Grants access permission to specified principal
(define-public (authorize-principal (resource-id uint) (target-principal principal))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (confirm-resource-ownership resource-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_AUTHENTICATION_FAILED)

    (map-set access-control-ledger
      { resource-id: resource-id, authorized-principal: target-principal }
      { 
        access-granted: true,
        permission-grantor: tx-sender,
        timestamp-granted: block-height
      }
    )
    (ok true)
  )
)

;; Revokes access permission from specified principal
(define-public (deauthorize-principal (resource-id uint) (target-principal principal))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
      (permission-record (unwrap! (map-get? access-control-ledger { resource-id: resource-id, authorized-principal: target-principal }) ERR_CALLER_NOT_AUTHORIZED))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (confirm-resource-ownership resource-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_AUTHENTICATION_FAILED)

    (map-delete access-control-ledger { resource-id: resource-id, authorized-principal: target-principal })
    (if (check-bookmark-status resource-id target-principal)
      (map-delete user-bookmark-registry { principal-user: target-principal, resource-id: resource-id })
      true
    )
    (ok true)
  )
)

;; Read-only query for permission status
(define-read-only (query-permission-status (resource-id uint) (caller-principal principal))
  (ok (validate-access-permission resource-id caller-principal))
)

;; Transfers resource ownership to new principal
(define-public (transfer-resource-ownership (resource-id uint) (recipient-principal principal))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (confirm-resource-ownership resource-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_AUTHENTICATION_FAILED)
    (asserts! (validate-principal-address recipient-principal) ERR_PRINCIPAL_INVALID)

    (map-set resource-registry
      { resource-id: resource-id }
      (merge resource-record { principal-owner: recipient-principal })
    )

    (map-set access-control-ledger
      { resource-id: resource-id, authorized-principal: recipient-principal }
      {
        access-granted: true,
        permission-grantor: tx-sender,
        timestamp-granted: block-height
      }
    )
    (ok true)
  )
)

;; Adds resource to user's bookmark collection
(define-public (bookmark-resource (resource-id uint))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (validate-access-permission resource-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (check-bookmark-status resource-id tx-sender)) ERR_DUPLICATE_ENTRY)

    (map-insert user-bookmark-registry
      { principal-user: tx-sender, resource-id: resource-id }
      {
        timestamp-bookmarked: block-height,
        timestamp-modified: block-height
      }
    )
    (ok true)
  )
)

;; Removes resource from user's bookmark collection
(define-public (unbookmark-resource (resource-id uint))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (check-bookmark-status resource-id tx-sender) ERR_COLLECTION_EMPTY)

    (map-delete user-bookmark-registry { principal-user: tx-sender, resource-id: resource-id })
    (ok true)
  )
)


;; Validates classification tag format and length
(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validates entire classification tag collection
(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; Checks if principal has valid address format
(define-private (validate-principal-address (address principal))
  (not (is-eq address 'ST000000000000000000002AMW42H))
)

;; Verifies resource exists in registry
(define-private (verify-resource-exists (resource-id uint))
  (is-some (map-get? resource-registry { resource-id: resource-id }))
)

;; Confirms caller owns specified resource
(define-private (confirm-resource-ownership (resource-id uint) (caller-principal principal))
  (match (map-get? resource-registry { resource-id: resource-id })
    resource-record (is-eq (get principal-owner resource-record) caller-principal)
    false
  )
)

;; Retrieves numeric weight value for resource
(define-private (fetch-resource-weight (resource-id uint))
  (default-to u0 
    (get numeric-weight 
      (map-get? resource-registry { resource-id: resource-id })
    )
  )
)

;; Validates principal has access permission
(define-private (validate-access-permission (resource-id uint) (caller-principal principal))
  (match (map-get? access-control-ledger { resource-id: resource-id, authorized-principal: caller-principal })
    permission-record (get access-granted permission-record)
    false
  )
)

;; Checks if resource is in user's bookmark collection
(define-private (check-bookmark-status (resource-id uint) (caller-principal principal))
  (is-some (map-get? user-bookmark-registry { principal-user: caller-principal, resource-id: resource-id }))
)

;; Public function to register new resource entry
(define-public (create-resource-entry (name (string-ascii 64)) (weight uint) (marker (string-ascii 32)) 
                                  (notes (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-resource-id (+ (var-get resource-sequence-id) u1))
    )
    (asserts! (> (len name) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len name) u65) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> weight u0) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (< weight u1000000000) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (> (len marker) u0) ERR_PARAMETER_INVALID)
    (asserts! (< (len marker) u33) ERR_PARAMETER_INVALID)
    (asserts! (> (len notes) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len notes) u129) ERR_STRING_VALIDATION_FAILED)
    (asserts! (validate-tag-collection tags) ERR_STRING_VALIDATION_FAILED)

    (map-insert resource-registry
      { resource-id: next-resource-id }
      {
        resource-name: name,
        principal-owner: tx-sender,
        numeric-weight: weight,
        block-registered: block-height,
        geo-marker: marker,
        metadata-notes: notes,
        classification-tags: tags
      }
    )

    (map-insert access-control-ledger
      { resource-id: next-resource-id, authorized-principal: tx-sender }
      { 
        access-granted: true,
        permission-grantor: tx-sender,
        timestamp-granted: block-height
      }
    )
    (var-set resource-sequence-id next-resource-id)
    (ok next-resource-id)
  )
)

;; Modifies existing resource properties
(define-public (modify-resource-entry (resource-id uint) (updated-name (string-ascii 64)) (updated-weight uint) 
                                  (updated-marker (string-ascii 32)) (updated-notes (string-ascii 128)) 
                                  (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (is-eq (get principal-owner resource-record) tx-sender) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (> (len updated-name) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len updated-name) u65) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> updated-weight u0) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (< updated-weight u1000000000) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (> (len updated-marker) u0) ERR_PARAMETER_INVALID)
    (asserts! (< (len updated-marker) u33) ERR_PARAMETER_INVALID)
    (asserts! (> (len updated-notes) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len updated-notes) u129) ERR_STRING_VALIDATION_FAILED)
    (asserts! (validate-tag-collection updated-tags) ERR_STRING_VALIDATION_FAILED)

    (map-set resource-registry
      { resource-id: resource-id }
      (merge resource-record { 
        resource-name: updated-name, 
        numeric-weight: updated-weight, 
        geo-marker: updated-marker, 
        metadata-notes: updated-notes, 
        classification-tags: updated-tags 
      })
    )
    (ok true)
  )
)

;; Read-only query for bookmark status
(define-read-only (query-bookmark-status (resource-id uint))
  (ok (check-bookmark-status resource-id tx-sender))
)

;; Validates operation with security code verification
(define-public (execute-verified-operation (resource-id uint) (verification-code uint) (operation-descriptor (string-ascii 32)))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
      (permission-record (unwrap! (map-get? access-control-ledger { resource-id: resource-id, authorized-principal: tx-sender }) ERR_ACCESS_DENIED))
      (computed-hash (+ resource-id block-height (get numeric-weight resource-record)))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (validate-access-permission resource-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len operation-descriptor) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len operation-descriptor) u33) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> verification-code u0) ERR_AUTHENTICATION_FAILED)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_AUTHENTICATION_FAILED)

    (map-set access-control-ledger
      { resource-id: resource-id, authorized-principal: tx-sender }
      (merge permission-record { timestamp-granted: block-height })
    )

    (ok computed-hash)
  )
)

;; Records activity event in permission ledger
(define-public (record-activity-event (resource-id uint) (event-category (string-ascii 32)) (event-description (string-ascii 96)))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (validate-access-permission resource-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len event-category) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len event-category) u33) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> (len event-description) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len event-description) u97) ERR_STRING_VALIDATION_FAILED)

    (map-set access-control-ledger
      { resource-id: resource-id, authorized-principal: tx-sender }
      { 
        access-granted: true,
        permission-grantor: tx-sender,
        timestamp-granted: block-height
      }
    )

    (ok block-height)
  )
)

;; Performs comprehensive integrity validation
(define-public (validate-resource-integrity (resource-id uint))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
      (owner-permission (map-get? access-control-ledger { resource-id: resource-id, authorized-principal: (get principal-owner resource-record) }))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (confirm-resource-ownership resource-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)

    (asserts! (is-some owner-permission) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get resource-name resource-record)) u0) (< (len (get resource-name resource-record)) u65)) ERR_STRING_VALIDATION_FAILED)
    (asserts! (and (> (get numeric-weight resource-record) u0) (< (get numeric-weight resource-record) u1000000000)) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (and (> (len (get geo-marker resource-record)) u0) (< (len (get geo-marker resource-record)) u33)) ERR_PARAMETER_INVALID)
    (asserts! (and (> (len (get metadata-notes resource-record)) u0) (< (len (get metadata-notes resource-record)) u129)) ERR_STRING_VALIDATION_FAILED)
    (asserts! (validate-tag-collection (get classification-tags resource-record)) ERR_STRING_VALIDATION_FAILED)

    (ok true)
  )
)

;; Administrative ownership transfer function
(define-public (admin-override-transfer (resource-id uint) (recipient-principal principal) (justification (string-ascii 64)))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMINISTRATOR) ERR_CALLER_NOT_AUTHORIZED)
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (validate-principal-address recipient-principal) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len justification) u65) ERR_STRING_VALIDATION_FAILED)
    (asserts! (not (is-eq recipient-principal (get principal-owner resource-record))) ERR_AUTHENTICATION_FAILED)

    (map-set resource-registry
      { resource-id: resource-id }
      (merge resource-record { principal-owner: recipient-principal })
    )

    (map-set access-control-ledger
      { resource-id: resource-id, authorized-principal: recipient-principal }
      {
        access-granted: true,
        permission-grantor: PROTOCOL_ADMINISTRATOR,
        timestamp-granted: block-height
      }
    )
    (ok true)
  )
)

;; Resets all permissions except owner
(define-public (reset-permission-registry (resource-id uint))
  (let
    (
      (resource-record (unwrap! (map-get? resource-registry { resource-id: resource-id }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (verify-resource-exists resource-id) ERR_RESOURCE_NOT_FOUND)
    (asserts! (confirm-resource-ownership resource-id tx-sender) ERR_CALLER_NOT_AUTHORIZED)

    (map-set access-control-ledger
      { resource-id: resource-id, authorized-principal: tx-sender }
      { 
        access-granted: true,
        permission-grantor: tx-sender,
        timestamp-granted: block-height
      }
    )
    (ok true)
  )
)

