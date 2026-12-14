.. -*- rst -*-

.. _get-access-rules-after-2-45:

Share access rules (since API v2.45)
====================================

Retrieve details about access rules

.. note::
  Starting from API version 2.82, access rule visibility can be restricted
  by a project user, or any user with "service" or "admin" roles. When
  restricted, the access_to and access_key fields will be redacted to other
  users. This redaction applies irrespective of the API version.

Describe share access rule
~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rest_method::  GET /v2/share-access-rules/{access_id}

.. versionadded:: 2.45

Retrieve details about a specified access rule.

Response codes
--------------

.. rest_status_code:: success status.yaml

   - 200

.. rest_status_code:: error status.yaml

   - 400
   - 401
   - 403
   - 404

Request
-------

.. rest_parameters:: parameters.yaml

   - project_id: project_id_path
   - access_id: access_id_path

Response parameters
-------------------

.. rest_parameters:: parameters.yaml

   - share_id: access_share_id
   - created_at: created_at
   - updated_at: updated_at
   - access_type: access_type
   - access_to: access_to
   - access_key: access_key_share_access_rules
   - state: state
   - access_level: access_level
   - id: access_rule_id
   - metadata: access_metadata

Response example
----------------

.. literalinclude:: samples/share-access-rules-show-response.json
   :language: javascript


List share access rules
~~~~~~~~~~~~~~~~~~~~~~~

.. rest_method::  GET /v2/share-access-rules?share_id={share-id}

.. versionadded:: 2.45

Lists the share access rules on a share.

.. note::
  This API replaces the older :ref:`List share access rules
  <get-access-rules-before-2-45>` API from version 2.45.

.. note::
  Starting from API version 2.82, access rule visibility can be restricted
  by a project user, or any user with "service" or "admin" roles. When
  restricted, the access_to and access_key fields will be redacted to other
  users. This redaction applies irrespective of the API version.

Response codes
--------------

.. rest_status_code:: success status.yaml

   - 200

.. rest_status_code:: error status.yaml

   - 400
   - 401
   - 403
   - 404
   - 409

Request
-------

.. rest_parameters:: parameters.yaml

   - project_id: project_id_path
   - share_id: share_id_access_rules_query
   - metadata: metadata

Response parameters
-------------------

.. rest_parameters:: parameters.yaml

   - metadata: access_metadata
   - access_type: access_type
   - access_key: access_key_share_access_rules
   - access_to: access_to
   - access_level: access_level
   - state: state
   - access_list: access_list
   - id: access_rule_id
   - created_at: created_at
   - updated_at: updated_at

Response example
----------------

.. literalinclude:: samples/share-access-rules-list-response.json
   :language: javascript


Update share access rule
~~~~~~~~~~~~~~~~~~~~~~~~

.. rest_method::  PUT /v2/share-access-rules/{access_id}

.. versionadded:: 2.88

Update ``access_level`` of a specified access rule.

Response codes
--------------

.. rest_status_code:: success status.yaml

   - 200

.. rest_status_code:: error status.yaml

   - 400
   - 401
   - 403
   - 404

Request
-------

.. rest_parameters:: parameters.yaml

   - project_id: project_id_path
   - access_id: access_id_path
   - access_level: access_level

Request example
---------------

.. literalinclude:: samples/share-access-rules-update-request.json
   :language: javascript

Response parameters
-------------------

.. rest_parameters:: parameters.yaml

   - share_id: access_share_id
   - created_at: created_at
   - updated_at: updated_at
   - access_type: access_type
   - access_to: access_to
   - access_key: access_key_share_access_rules
   - state: state
   - access_level: access_level
   - id: access_rule_id
   - metadata: access_metadata

Response example
----------------

.. literalinclude:: samples/share-access-rules-update-response.json
   :language: javascript


Issue a certificate for a share access rule
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rest_method::  POST /v2/share-access-rules/{access_id}/action

.. versionadded:: 2.100

Signs the TLS client certificate that a ``cert`` access rule admits.

The rule must be ``active``, and its ``access_to`` must be
``URI:urn:openstack:project:<project_id>`` with the project that the share
belongs to. The certificate names this project, whatever the signing request
asks for: only the public key of the request is used. A caller with the
``service`` role can have the certificate of any project that has such a rule.

Response codes
--------------

.. rest_status_code:: success status.yaml

   - 200

.. rest_status_code:: error status.yaml

   - 400
   - 401
   - 403
   - 404
   - 409
   - 501

Request
-------

.. rest_parameters:: parameters.yaml

   - project_id: project_id_path
   - access_id: access_id_path
   - issue_certificate: issue_certificate
   - csr: issue_certificate_csr

Request example
---------------

.. literalinclude:: samples/share-access-rules-issue-certificate-request.json
   :language: javascript

Response parameters
-------------------

.. rest_parameters:: parameters.yaml

   - access_id: issue_certificate_access_id
   - access_to: issue_certificate_access_to
   - certificate: issue_certificate_certificate
   - ca_certificates: issue_certificate_ca_certificates
   - serial_number: issue_certificate_serial_number
   - expires_at: issue_certificate_expires_at

Response example
----------------

.. literalinclude:: samples/share-access-rules-issue-certificate-response.json
   :language: javascript
