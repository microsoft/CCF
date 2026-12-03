Reproducible Build
==========================

This section explains how :term:`Users` can reproduce CCF RPM packages using published build manifests.

.. note::

    CCF 8.x releases are built on Azure Linux 4, which cannot yet pin its package repositories to a snapshot time.
    They are not currently reproducible, and do not publish the files described below.
    This procedure applies to CCF 7.x and earlier releases.

Reproducible builds enables our published packages to be independently verified. For each official CCF release `published to GitHub <https://github.com/microsoft/CCF/releases>`_, we provide:

- A ``reproduce.json`` manifest containing the container image, snapshot time, and git commit.
- A ``start_container_and_reproduce_rpm.sh`` script needed to reproduce the RPM build.

To reproduce a package:

1. Download the ``reproduce.json`` file for the desired release.
2. Run the ``start_container_and_reproduce_rpm.sh`` script with the manifest as input:

.. code-block:: bash

    # Set CCF_VERSION to the latest release
    $ export CCF_VERSION=$(curl -Ls -o /dev/null -w %{url_effective} https://github.com/microsoft/CCF/releases/latest | sed 's/^.*ccf-//')
    # To reproduce a different release, set CCF_VERSION to its version without the ccf- prefix.
    $ wget https://github.com/microsoft/CCF/releases/download/ccf-${CCF_VERSION}/reproduce.json
    $ wget https://github.com/microsoft/CCF/releases/download/ccf-${CCF_VERSION}/start_container_and_reproduce_rpm.sh
    $ chmod +x ./start_container_and_reproduce_rpm.sh 
    $ ./start_container_and_reproduce_rpm.sh reproduce.json

This builds the RPM in a container and outputs it to ``./reproduced/``. You can then compare it with the official RPM to verify they are identical:

.. code-block:: bash

    # Use the same CCF_VERSION as above.
    $ wget https://github.com/microsoft/CCF/releases/download/ccf-${CCF_VERSION}/ccf_devel_${CCF_VERSION}_x86_64.rpm
    $ cmp ./ccf_devel_${CCF_VERSION}_x86_64.rpm ./reproduced/ccf_devel_${CCF_VERSION}_x86_64.rpm