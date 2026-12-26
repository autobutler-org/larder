# Recovery and key changes

What you need for any recovery, kept outside larder:

- the configuration file
- the root key, or the recovery key
- the credentials of the backup bucket

## When the database is lost

The bucket is still there, or it is lost as well. The steps are the same.

1. Stop every server.
2. Create an empty Postgres database and put its URL in the file that `database.url_file` names. Do not run
   `larder migrate`. Larder refuses a database that has tables, so nothing is overwritten.
3. If the bucket is lost too, create an empty one and name it in `storage`.
4. Look at the snapshots, and restore the latest:

   ```sh
   larder restore --config larder.yaml --list
   larder restore --config larder.yaml
   ```

   If the backup bucket holds snapshots of more than one database, choose one with `--snapshot`. After a failure the
   database is still empty. Correct what the message names and run the command again. It does not copy an object twice.
5. Start the servers. `larder token list` shows the tokens. One that was revoked after the snapshot works again, so
   revoke it once more.
6. Pull a hosted image. Push again what was pushed after the snapshot.
7. Once nothing is missing, allow larder to delete objects the database does not know:

   ```sh
   larder cleanup allow --config larder.yaml
   ```

   Until then larder keeps them, since they may be content from after the snapshot.
8. Check that `larder.job.last_success.age{job="backup"}` falls. The restored database writes to a new folder in the
   backup bucket. Delete the old folder by hand when you no longer need it.

Cached content is fetched again when someone asks for it. Images first seen after the snapshot start their minimum age
again. The Go index is not in the snapshot. Larder reads it again, and answers requests for Go modules with 503 until it
is done, which takes about 20 minutes for a minimum age of 7 days.

If only the bucket is lost, do the same with a new database: the old one names objects that are gone.

To rehearse, use another database and another bucket in `storage`, with the same `backup` section. The rehearsal cannot
harm the backups of the real one.

## When the root key is lost

The recovery key replaces it. Use it on a machine you trust, and only for these commands.

1. Stop every server.
2. Create a new root key, and name it alone in `encryption.root_key_files`:

   ```sh
   larder key generate --out /etc/larder/root-2.key
   ```

3. If the database is intact, move it to the new key:

   ```sh
   larder key rotate-root --config larder.yaml --recovery-key recovery.key
   ```

   If it is lost, follow the steps above with
   `larder restore --config larder.yaml --recovery-key recovery.key`.
4. Start the servers and run `larder backup`.

The recovery key cannot tell what larder wrote from what someone else encrypted to it. If someone else may have had write
access to the database or to the backup bucket, compare the hosted digests with another source before you trust them.

Without the root key and the recovery key, nothing can be read again.

## Changing the root key

Servers go on serving during all of this. Use a new file name for the new key, and never replace the content of the old
file: a running server has read it already.

1. `larder key generate --out /etc/larder/root-2.key`, and give the file to every server.
2. Set `root_key_files: [root.key, root-2.key]` with absolute paths, and restart the servers one after the other. Now all
   accept both keys.
3. Set `root_key_files: [root-2.key, root.key]` and restart them again. Now all encrypt to the new key.
4. Run `larder key rotate-root` with the same configuration. It refuses while a server is behind, and a server that was
   killed counts for one more minute. It changes every key in one transaction and no stored object.
5. Set `root_key_files: [root-2.key]`, restart the servers, and run `larder backup`.
6. Destroy the old key. It still opens the snapshots from before step 3, which larder deletes after 7 days. If the old key
   leaked, delete them from the backup bucket now, and change the data key too: whoever had both the old key and a copy
   of the database has the data key.

## Changing the data key

```sh
larder key rotate-data --config larder.yaml
larder key reencrypt --config larder.yaml
```

The first command adds a key, which all servers use for new objects at once. The second writes every hosted object again
with the new key. Both can run while servers do. Stop the second whenever you like and run it again to go on. It says so
when pushes in progress began under the older key; run it once more after an hour.

`reencrypt` needs as much free space in the bucket as the hosted objects take, for 8 days. The next backup copies the new
objects too.

Cached objects keep the old key, and so do the records of when an image was first seen. The old key therefore stays in the
database, and larder goes on accepting what it signed.
