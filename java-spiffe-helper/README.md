# JAVA-SPIFFE Helper

The JAVA-SPIFFE Helper is a simple utility for fetching X.509 SVID certificates from the SPIFFE Workload API, 
and storing the Private Key and the chain of certificates in a Java KeyStore in disk, and the trusted bundles (CAs)
in a separated TrustStore in disk.

The Helper automatically gets the SVID updates and stores them in the KeyStore and TrustStore.

Before upgrading from 0.8.17, move manually installed trusted certificates that must be retained to aliases outside
`<trust-domain>.<ASCII numeric index>`. Matching entries can be deleted on the first Helper update even if the
Helper did not create them. See the [0.9.0 upgrade instructions](../CHANGELOG.md#upgrade-considerations) for this risk, stale authority cleanup
and failure exit handling.

## Usage

On Linux:

`java -jar java-spiffe-helper-0.10.1-linux-x86_64.jar`

For macOS, build the Helper locally from the repository root on the target architecture. The tag release workflow
builds the published Helper JAR on Ubuntu; the macOS examples below use locally built JARs.

```sh
./gradlew :java-spiffe-helper:shadowJar
```

The output is written to `java-spiffe-helper/build/libs/` with a classifier for the build host.

On macOS x86_64, run the locally built JAR:

```sh
java -jar java-spiffe-helper/build/libs/java-spiffe-helper-0.10.1-osx-x86_64.jar
```

On macOS aarch64, run the locally built JAR:

```sh
java -jar java-spiffe-helper/build/libs/java-spiffe-helper-0.10.1-osx-aarch_64.jar
```

You can run the utility with the `-c` or `--config` option to specify the path to the configuration file. By default, it
will look for a configuration file named `conf/java-spiffe-helper.properties` in the current working directory.

## Config file

```
keyStorePath = /tmp/keystore.p12
keyStorePass = example123
keyPass = pass123

trustStorePath = /tmp/truststore.p12
trustStorePass = otherpass123

keyStoreType = pkcs12

keyAlias = spiffe

spiffeSocketPath = unix:/tmp/agent.sock
```

### Configuration Properties

| Configuration      | Description                                                                   | Default value                                         |
 |--------------------|-------------------------------------------------------------------------------|-------------------------------------------------------|
| `keyStorePath`     | Path to the Java KeyStore File for storing the Private Key and chain of certs | none                                                  |
| `keyStorePass`     | Password to protect the Java KeyStore File                                    | none                                                  |
| `keyPass`          | Password to protect the Private Key entry in the KeyStore                     | none                                                  |
| `trustStorePath`   | Path to the Java TrustStore File for storing the trusted bundles              | none                                                  |
| `trustStorePass`   | Password to protect the Java TrustStore File                                  | none                                                  |
| `keyStoreType`     | Java KeyStore Type. (`pkcs12` and `jks` are supported). Case insensitive.     | pkcs12                                                |
| `keyAlias`         | Alias for the Private Key entry                                               | spiffe                                                |
| `spiffeSocketPath` | Path the Workload API                                                         | Read from the system variable: SPIFFE_ENDPOINT_SOCKET |

KeyStore and TrustStore **must** be in separate files. If `keyStorePath` and `trustStorePath` points to the same file,
an error is shown. 
If the store files do not exist, they are created. 

The default and **recommended KeyStore Type** is `PKCS12`. The same type is used for both KeyStore and TrustStore.

It is **strongly recommended** to set restrictive file permissions for KeyStore file, since it stores a private key: 

`chmod 600 keystore_file_name`

Make sure the process running the JAVA-SPIFFE Helper has _write_ permission on the KeyStore files. For atomic
replacement (see [How files are written](#how-files-are-written)), it also needs write permission on their directories.

### Debug

To check that the certs are being stored in the KeyStore:

`keytool -list -v -keystore keystore.path -storepass example123`

The output should be a `Private Key Entry`:

```
Keystore type: PKCS12
Keystore provider: SUN

Your keystore contains 1 entry

Alias name: spiffe
Creation date: Jun 2, 2020
Entry type: PrivateKeyEntry

Owner: O=SPIFFE, C=US
Issuer: O=SPIFFE, C=US
...
```

In the case of the TrustStore, it should display a `trustedCertEntry`:

```
Keystore type: PKCS12
Keystore provider: SUN

Your keystore contains 1 entry

Alias name: example.org.0
Creation date: Jun 2, 2020
Entry type: trustedCertEntry

Owner: O=SPIFFE, C=US
Issuer: O=SPIFFE, C=US
...
```

Trusted certificate aliases have the form `<trust-domain>.<numeric-index>`, for example `example.org.0`.
The index consists entirely of ASCII digits. Certificate entries matching this format are managed by the Helper;
reserve these aliases for Workload API bundles. Other aliases and private key entries are preserved.
If a private-key entry uses an alias needed by a bundle, the trust update fails and preserves the key. The identity
KeyStore may already have been written when this failure occurs.

Each X.509 context update replaces all Helper-managed authorities with the complete bundle set, removing stale indexes
and authorities for trust domains no longer present. The replacement is prepared in a separate in-memory KeyStore and
the TrustStore is written once per update. If preparing or serializing the replacement fails, the live in-memory
TrustStore and existing file remain unchanged. The replacement becomes the live store only after the write succeeds.
The private key entry in the KeyStore is updated the same way. If any update fails, including an I/O failure while
writing the file, the live in-memory store keeps its previous entries, so a later successful write does not persist
the failed update.

### How files are written

Where it can't change who has access to the file, the Helper replaces a store file atomically: it writes a hidden
temporary file in the same directory (`.<file name>.<16 hex digits>.tmp`, with a long file name shortened to fit),
flushes it and renames it over the store file. A reader sees the previous store or the new one, never a partial file. A symbolic link at the path is kept and its
target is replaced. Temporary files left by an interrupted run are removed when the store is opened, if they are more
than an hour old. A new file is created with the permissions any new file gets (the umask and the directory's default
ACL).

Replacing an existing file depends on the platform, because the JDK reads and copies ACLs only on some:

| Platform | Existing store file |
| --- | --- |
| Linux | Replaced atomically if it has no group or other permissions and no setuid, setgid or sticky bit (for example `rw-------`), and written in place otherwise. On a file with an ACL, the group permissions are the ACL's mask. |
| Windows, and other systems where the JDK exposes ACLs | Replaced atomically. The replacement gets the file's ACL, and must already have its owner. |
| macOS and other Unix | Written in place. ACL entries grant access whatever the permissions are, and the JDK can't read them. |

The replacement must already have the file's owner, and its group where the JDK exposes POSIX attributes, because the
Helper never changes either. If it doesn't, the file is written in place. The same happens when the process isn't
allowed to create the temporary file or to read or copy the file's permissions or ACL, when the file is a mount point (a
bind-mounted file) or a mount check can't complete, or when the file system can't rename atomically or the rename is
denied (for example by a Windows reader holding the file). Each time, the Helper logs one warning per file giving the
reason. A read-only file, or one that isn't a regular file, is written in place and fails as before. A failed or
interrupted write in place can leave a partial file. Any other failure of the replacement, such as an I/O error or no
space left, also while inspecting the file or copying its attributes, fails the update and leaves the existing file
unchanged.

The Helper never gives a replaced file more access than it had, but it doesn't preserve ACL metadata on Linux and
macOS. A file replaced under a directory with a default ACL carries the entries inherited from it, masked by the file's
permissions, and loosening the mode later, for example `chmod g+r`, can make them effective.

On Linux, the Helper detects a mount point from `/proc/self/mountinfo` and from the file's file store differing from its
directory's, and treats the file as a mount point if it can't compare the file stores or read or parse `/proc/self/mountinfo`. It doesn't see
mounts in a mount namespace it doesn't share, for example one made by a sidecar or the host. A store file bind-mounted
there isn't necessarily a failure: the update can succeed while that namespace keeps seeing the previous file, so a
consumer in it reads a stale store. Mount the directory that holds the store files, not the files.

A replaced file is a new inode: a process that has the old file open keeps reading the old content until it reopens the
path, and hard links aren't updated. To detect updates, watch the directory or poll the modification time. On Linux, a
`WatchService` on the directory reports `ENTRY_CREATE` for the store file and no `ENTRY_MODIFY`, so a watch that only
handles `ENTRY_MODIFY` misses the update. Writes in place, and the JDK's polling `WatchService` on macOS, report
`ENTRY_MODIFY`.

The KeyStore and TrustStore are written separately, KeyStore first, so a reader can see the new KeyStore with the
previous TrustStore.
