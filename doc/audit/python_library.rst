Python Library
==============

This page describes the Python API of the :py:class:`ccf.ledger` module which can be used by auditors to parse a CCF ledger.

The latest version of the CCF Python tools package is `available on PyPi <https://pypi.org/project/ccf/>`_ and can be installed as follows:

.. code-block:: bash

    $ pip install ccf

.. tip::

    Use the :ref:`read_ledger.py` to display the content of a CCF ledger from the command line.

Tutorial
--------

This tutorial demonstrates how to parse the ledger produced by a CCF node. It shows a very basic example which loops through all transactions in the ledger and displays the content of all updates to a well-known built-in table.

First, the paths to the ledger directories should be set:

.. code-block:: python

    ledger_dirs = ["</path/to/ledger/dir>"] # List of a single ledger directory

.. note:: By default, ledger directories are created under the node directory (See :ref:`operations/configuration:``ledger``` configuration entry).

Then, import the ledger module and instantiate a :py:class:`ccf.ledger` object:

.. literalinclude:: ../../python/ledger_tutorial.py
    :language: py
    :start-after: SNIPPET_START: create_ledger
    :end-before: SNIPPET_END: create_ledger

By default, non-committed ledger files are ignored, unless the ``committed_only`` argument is set to ``False``.

In this particular example, a target table is set. This is a public table that can be read and audited from the ledger directly. In this example, the target table is the well-known ``public:ccf.gov.nodes.info`` table that keeps track of all nodes in the network.

.. literalinclude:: ../../python/ledger_tutorial.py
    :language: py
    :start-after: SNIPPET: target_table
    :lines: 1

.. note:: In practice, it is likely that auditors will want to run more elaborate logic when parsing the ledger. For example, this might involve auditing governance operations and looping over multiple tables.

Finally, the ledger can be iterated over. For each transaction in the ledger, the public tables changed within that transaction are observed. If the target table is included, we loop through all keys and values modified in that transaction.

.. literalinclude:: ../../python/ledger_tutorial.py
    :language: py
    :start-after: SNIPPET_START: iterate_over_ledger
    :end-before: SNIPPET_END: iterate_over_ledger

To verify ledger integrity, pass each transaction to a ``LedgerValidator``:

.. code-block:: python

    validator = ccf.ledger.LedgerValidator()
    for chunk in ledger:
        for transaction in chunk:
            validator.add_transaction(transaction)

At the default ``FULL`` verification level, ``LedgerValidator`` requires and verifies, in every signature transaction, a COSE signature of each service signing identity published in the ledger so far, including the ML-DSA identity.
It rejects a published signing identity whose key is not that of the corresponding service certificate, and an ML-DSA identity published without an ML-DSA service certificate, or the reverse.

To verify a single signature transaction, call ``ccf.signatures.verify_all_root_signatures`` with the service public keys in ``RootSignatureCollateral.signing_keys``: each key given must have signed the transaction.
A ``PQ`` signature with no key given is not verified, while the ``CLASSICAL`` signature is always verified, with its key or else the service certificate in ``RootSignatureCollateral.service_cert_pem``, and the call raises if neither is given.

``LedgerValidator`` automatically prunes its Merkle tree to limit memory use when verifying large ledgers.

For trees used directly, ``ccf.merkletree.MerkleTree.flush(index)`` discards leaves before ``index`` without changing the root.
New leaves can still be appended.

.. _read_ledger.py:

``read_ledger.py`` command line utility
---------------------------------------

The ``read_ledger.py`` command line utility can be used to parse, verify the integrity and display the public content of the ledger directory:

.. code-block:: bash

    $ read_ledger.py /path/to/ledger/dir
    Reading ledger from ['/path/to/ledger/dir']
    Contains 9 chunks
    chunk /path/to/first/ledger/chunk (committed)
      txid 2.1 (9 public tables) [1234 bytes] # Number of tables written at transaction 2.1
        table "public:ccf.gov.constitution" (1 write): # 1 write to this table at transaction 2.1
          <u64: 0>: # key
            "class Action ..." # value
        table "public:ccf.gov.members.acks" (2 writes): # 2 writes to this table at transaction 2.1
            ...
      txid 2.31 (0 public tables) [94 bytes] # transaction 2.31 is private only
      -- private: 94 bytes # size of private entry
    ...
    Ledger verification complete
    Verified FULL - 52 transactions, 15 signatures, until 2.52 # Ledger integrity verified up to transaction 2.52

By default, non-committed ledger files are ignored, unless the ``--uncommitted`` command line argument is specified.

Verification Levels
~~~~~~~~~~~~~~~~~~~

The ``read_ledger.py`` utility supports multiple verification levels via the ``--verification-level`` option, allowing you to trade off between computation cost and security guarantees:

- ``NONE``: No verification, just parse the ledger structure. Use this for quickly reading individual ledger chunks or when integrity is not a concern.
- ``OFFSETS``: Validate that the offset table is consistent and points to valid transaction boundaries.
- ``HEADERS``: Validate transaction headers (size, version, and flags are valid values).
- ``MERKLE``: Validate merkle tree consistency by checking that each signature's merkle root matches the computed tree (trusts the first signature).
- ``FULL`` (default): Full cryptographic verification including signature validation and node certificate checks.

.. code-block:: bash

    # Parse a single ledger chunk without verification
    $ read_ledger.py /path/to/ledger/chunk --verification-level=NONE

    # Validate structure but skip expensive cryptographic operations
    $ read_ledger.py /path/to/ledger/dir --verification-level=HEADERS

    # Full verification (default)
    $ read_ledger.py /path/to/ledger/dir --verification-level=FULL

.. note::
    The ``--insecure-skip-verification`` flag is deprecated. Use ``--verification-level=NONE`` instead.

Alternatively, ``read_ledger.py`` can parse the content of a snapshot file:

.. code-block:: bash

    $ read_ledger.py --snapshot /path/to/snapshot/file
    Reading snapshot from /path/to/snapshot/file (committed)
      txid 2.12 (15 public tables) [1234 bytes]
    ...

.. note::

    The output of the ``read_ledger.py`` utility can be filtered by :ref:`key-value store table <build_apps/kv/kv_how_to:Map Naming>` using the ``--tables <regex>`` arguments, e.g.:

    .. code-block:: bash

        $ read_ledger.py /path/to/ledger/dir --tables ".*ccf.gov.proposals.*"
        # Only displays governance proposal related tables

Example
-------

An example of how to read and verify entries on the ledger can be found in :ccf_repo:`governance_history.py </tests/governance_history.py>`, which verifies the member voting history for a short-lived service.

Since every vote request is signed by the voting member, verified by the primary node and then stored on the ledger, the test performs the following (this sequence of operations is performed sequentially per transaction):

 1. Read and store the member certificates
 2. Read an entry from the ``public:ccf.gov.cose_history`` table (each entry in the table contains the member id of the voting member, along with their latest COSE Sign1 signed request)
 3. Create a public key using the certificate of the voting member (which was stored on step 1)
 4. Verify the COSE Sign1 signature using the public key. Proposal creation entries have a detached payload, so the proposal body must first be read from the ``public:ccf.gov.proposals`` table in the same transaction and supplied as the detached payload. Entries written by older versions of CCF embed the proposal payload instead, and the example accepts both forms
 5. Repeat steps 2 - 4 until all voting history entries have been read

``ledger_code.py`` command line utility
---------------------------------------

The ``ledger_code.py`` command line utility can be used to display the history of code changes in a ledger:

.. code-block:: bash

    $ ledger_code.py -s /path/to/ledger/dir
    2.1 Introduced : [('AMD_SEV_SNP_v1', '3258fb')]
    2.103 Introduced : [('AMD_SEV_SNP_v1', '048b8c')]
    3.175 Removed : [('AMD_SEV_SNP_v1', '3258fb')]

    $ ledger_code.py -vs /path/to/ledger/dir
    2.1: {('AMD_SEV_SNP_v1', '3258fb'): ['9b013f']}
    2.3: {('AMD_SEV_SNP_v1', '3258fb'): ['9b013f', 'beb114']}
    2.5: {('AMD_SEV_SNP_v1', '3258fb'): ['9b013f', 'beb114', '6ff2f4']}
    2.103: {('AMD_SEV_SNP_v1', '3258fb'): ['9b013f', 'beb114', '6ff2f4'], ('AMD_SEV_SNP_v1', '048b8c'): ['3ebd58']}
    2.119: {('AMD_SEV_SNP_v1', '3258fb'): ['9b013f', 'beb114', '6ff2f4'], ('AMD_SEV_SNP_v1', '048b8c'): ['3ebd58', '53cb2a']}
    2.146: {('AMD_SEV_SNP_v1', '3258fb'): ['9b013f', 'beb114', '6ff2f4'], ('AMD_SEV_SNP_v1', '048b8c'): ['3ebd58', '53cb2a', '1d1396']}
    2.152: {('AMD_SEV_SNP_v1', '3258fb'): ['beb114', '6ff2f4'], ('AMD_SEV_SNP_v1', '048b8c'): ['3ebd58', '53cb2a', '1d1396']}
    3.156: {('AMD_SEV_SNP_v1', '3258fb'): ['beb114', '6ff2f4'], ('AMD_SEV_SNP_v1', '048b8c'): ['3ebd58', '53cb2a', '1d1396']}
    3.165: {('AMD_SEV_SNP_v1', '3258fb'): ['6ff2f4'], ('AMD_SEV_SNP_v1', '048b8c'): ['3ebd58', '53cb2a', '1d1396']}
    3.168: {('AMD_SEV_SNP_v1', '3258fb'): ['6ff2f4'], ('AMD_SEV_SNP_v1', '048b8c'): ['3ebd58', '53cb2a', '1d1396']}
    3.175: {('AMD_SEV_SNP_v1', '048b8c'): ['3ebd58', '53cb2a', '1d1396']}
    4.179: {('AMD_SEV_SNP_v1', '048b8c'): ['3ebd58', '53cb2a', '1d1396']}

As with ``read_ledger.py``, non-committed ledger files are ignored, unless the ``--uncommitted`` command line argument is specified.

API
---

.. autoclass:: ccf.ledger.VerificationLevel
    :members:
    :undoc-members:

.. autoclass:: ccf.ledger.Ledger
    :members:

.. autoclass:: ccf.ledger.LedgerChunk
    :members:

.. autoclass:: ccf.ledger.Transaction
    :inherited-members:
    :members:

.. autoclass:: ccf.ledger.Snapshot
    :inherited-members:
    :members:

.. autoclass:: ccf.ledger.PublicDomain
    :members:

.. automodule:: ccf.receipt
    :members: