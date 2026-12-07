package jp.rumi_room.smtpd.plugin.fsvbox;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import jp.rumi_room.smtpd.api.Mailbox.MailSummary;
import jp.rumi_room.smtpd.api.Mailbox.Mailbox;

/**
 * ファイルシステム上のメールボックス1つ分。
 * 配置は <user_dir>/<folder>/<mail_id>.eml、UIDとフラグは <folder>/index.txt で管理する。
 */
public class FsMailbox implements Mailbox {
	private final Path user_dir;

	private final static ConcurrentHashMap<String, Object> LOCK_TABLE = new ConcurrentHashMap<String, Object>();

	public FsMailbox(Path user_dir) {
		this.user_dir = user_dir;
	}

	static Object lock_for(Path user_dir) {
		return LOCK_TABLE.computeIfAbsent(user_dir.toAbsolutePath().toString(), key -> new Object());
	}

	@Override
	public List<String> folder_list() {
		List<String> folder_list = new ArrayList<String>();
		synchronized (lock_for(user_dir)) {
			try {
				Files.createDirectories(user_dir.resolve("INBOX"));
				DirectoryStream<Path> stream = Files.newDirectoryStream(user_dir);
				try {
					for (Path path : stream) {
						if (Files.isDirectory(path)) {
							folder_list.add(path.getFileName().toString());
						}
					}
				} finally {
					stream.close();
				}
			} catch (IOException ex) {
				//一覧が取れなければ空で返す
			}
		}
		folder_list.sort(null);
		return folder_list;
	}

	@Override
	public List<MailSummary> mail_list(String folder) {
		List<MailSummary> mail_list = new ArrayList<MailSummary>();
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null || Files.isDirectory(folder_dir) == false) return mail_list;
		synchronized (lock_for(user_dir)) {
			FolderIndex index = load_index(folder_dir);
			boolean changed = index.assign_missing(folder_dir);
			if (changed) save_index(folder_dir, index);
			for (IndexEntry entry : index.entry_list) {
				Path mail_path = folder_dir.resolve(entry.mail_id + ".eml");
				try {
					mail_list.add(new MailSummary(
						entry.mail_id,
						Files.size(mail_path),
						Files.getLastModifiedTime(mail_path).toMillis(),
						entry.uid,
						new ArrayList<String>(entry.flags)
					));
				} catch (IOException ex) {
					//読めないメールは飛ばす
				}
			}
		}
		mail_list.sort(new Comparator<MailSummary>() {
			@Override
			public int compare(MailSummary a, MailSummary b) {
				return Long.compare(a.uid(), b.uid());
			}
		});
		return mail_list;
	}

	@Override
	public InputStream open_mail(String folder, String mail_id) {
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null) return null;
		if (is_safe_name(mail_id) == false) return null;
		Path mail_path = folder_dir.resolve(mail_id + ".eml");
		try {
			if (Files.isRegularFile(mail_path) == false) return null;
			return Files.newInputStream(mail_path);
		} catch (IOException ex) {
			return null;
		}
	}

	@Override
	public boolean delete_mail(String folder, String mail_id) {
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null || is_safe_name(mail_id) == false) return false;
		synchronized (lock_for(user_dir)) {
			try {
				boolean deleted = Files.deleteIfExists(folder_dir.resolve(mail_id + ".eml"));
				FolderIndex index = load_index(folder_dir);
				index.remove(mail_id);
				save_index(folder_dir, index);
				return deleted;
			} catch (IOException ex) {
				return false;
			}
		}
	}

	@Override
	public String append_mail(String folder, byte[] data, List<String> flags) {
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null) return null;
		String mail_id = UUID.randomUUID().toString();
		synchronized (lock_for(user_dir)) {
			try {
				Files.createDirectories(folder_dir);
				Files.write(folder_dir.resolve(mail_id + ".eml"), data);
				FolderIndex index = load_index(folder_dir);
				index.add(mail_id, flags);
				save_index(folder_dir, index);
				return mail_id;
			} catch (IOException ex) {
				return null;
			}
		}
	}

	/**
	 * 受信メールをmessage_idの名前で保存する（SMTP受信経路用）
	 */
	boolean store_received(String folder, String message_id, byte[] data) {
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null) folder_dir = user_dir.resolve("INBOX");
		synchronized (lock_for(user_dir)) {
			try {
				Files.createDirectories(folder_dir);
				Files.write(folder_dir.resolve(message_id + ".eml"), data);
				FolderIndex index = load_index(folder_dir);
				index.add(message_id, null);
				save_index(folder_dir, index);
				return true;
			} catch (IOException ex) {
				return false;
			}
		}
	}

	@Override
	public boolean set_flags(String folder, String mail_id, List<String> flags) {
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null) return false;
		synchronized (lock_for(user_dir)) {
			FolderIndex index = load_index(folder_dir);
			IndexEntry entry = index.find(mail_id);
			if (entry == null) return false;
			entry.flags = flags == null ? new ArrayList<String>() : new ArrayList<String>(flags);
			save_index(folder_dir, index);
			return true;
		}
	}

	@Override
	public boolean create_folder(String folder) {
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null) return false;
		synchronized (lock_for(user_dir)) {
			try {
				if (Files.exists(folder_dir)) return false;
				Files.createDirectories(folder_dir);
				save_index(folder_dir, new FolderIndex());
				return true;
			} catch (IOException ex) {
				return false;
			}
		}
	}

	@Override
	public boolean delete_folder(String folder) {
		if (folder == null || folder.equalsIgnoreCase("INBOX")) return false;
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null || Files.isDirectory(folder_dir) == false) return false;
		synchronized (lock_for(user_dir)) {
			try {
				DirectoryStream<Path> stream = Files.newDirectoryStream(folder_dir);
				try {
					for (Path path : stream) Files.deleteIfExists(path);
				} finally {
					stream.close();
				}
				Files.deleteIfExists(folder_dir);
				return true;
			} catch (IOException ex) {
				return false;
			}
		}
	}

	@Override
	public boolean rename_folder(String old_name, String new_name) {
		if (old_name == null || old_name.equalsIgnoreCase("INBOX")) return false;
		Path old_dir = resolve_folder(old_name);
		Path new_dir = resolve_folder(new_name);
		if (old_dir == null || new_dir == null) return false;
		synchronized (lock_for(user_dir)) {
			try {
				if (Files.isDirectory(old_dir) == false || Files.exists(new_dir)) return false;
				Files.move(old_dir, new_dir);
				return true;
			} catch (IOException ex) {
				return false;
			}
		}
	}

	@Override
	public long uid_validity(String folder) {
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null) return 1;
		synchronized (lock_for(user_dir)) {
			FolderIndex index = load_index(folder_dir);
			return index.uid_validity;
		}
	}

	@Override
	public long uid_next(String folder) {
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null) return 1;
		synchronized (lock_for(user_dir)) {
			FolderIndex index = load_index(folder_dir);
			index.assign_missing(folder_dir);
			return index.next_uid;
		}
	}

	/**
	 * フォルダ名からパスを作る（ディレクトリ脱出はnull）
	 */
	private Path resolve_folder(String folder) {
		if (is_safe_name(folder) == false) return null;
		return user_dir.resolve(folder);
	}

	private static boolean is_safe_name(String name) {
		if (name == null || name.isEmpty()) return false;
		if (name.contains("/") || name.contains("\\") || name.contains("..")) return false;
		if (name.startsWith(".")) return false;
		return true;
	}

	private FolderIndex load_index(Path folder_dir) {
		FolderIndex index = new FolderIndex();
		Path index_path = folder_dir.resolve("index.txt");
		try {
			if (Files.isRegularFile(index_path)) {
				for (String line : Files.readAllLines(index_path, StandardCharsets.UTF_8)) {
					line = line.trim();
					if (line.isEmpty()) continue;
					if (line.startsWith("#")) {
						for (String token : line.substring(1).trim().split("\\s+")) {
							int eq = token.indexOf('=');
							if (eq < 0) continue;
							String key = token.substring(0, eq);
							String value = token.substring(eq + 1);
							try {
								if (key.equals("uidvalidity")) index.uid_validity = Long.parseLong(value);
								if (key.equals("next")) index.next_uid = Long.parseLong(value);
							} catch (NumberFormatException ex) {
								//壊れた値は既定のまま
							}
						}
						continue;
					}
					String[] part_list = line.split("\\s+", 3);
					if (part_list.length < 2) continue;
					IndexEntry entry = new IndexEntry();
					entry.mail_id = part_list[0];
					try {
						entry.uid = Long.parseLong(part_list[1]);
					} catch (NumberFormatException ex) {
						continue;
					}
					if (part_list.length >= 3 && part_list[2].equals("-") == false) {
						for (String flag : part_list[2].split(",")) {
							if (flag.isEmpty() == false) entry.flags.add(flag);
						}
					}
					index.entry_list.add(entry);
					if (entry.uid >= index.next_uid) index.next_uid = entry.uid + 1;
				}
			}
		} catch (IOException ex) {
			//読めなければ空の索引として扱う
		}
		return index;
	}

	private void save_index(Path folder_dir, FolderIndex index) {
		try {
			StringBuilder sb = new StringBuilder();
			sb.append("#uidvalidity=").append(index.uid_validity).append(" next=").append(index.next_uid).append("\n");
			for (IndexEntry entry : index.entry_list) {
				sb.append(entry.mail_id).append(" ").append(entry.uid).append(" ");
				sb.append(entry.flags.isEmpty() ? "-" : String.join(",", entry.flags)).append("\n");
			}
			Path tmp = folder_dir.resolve("index.txt.tmp");
			Files.write(tmp, sb.toString().getBytes(StandardCharsets.UTF_8));
			Files.move(tmp, folder_dir.resolve("index.txt"), StandardCopyOption.REPLACE_EXISTING);
		} catch (IOException ex) {
			//索引が書けなくてもメール自体は残る（次回読み直しで復旧）
		}
	}

	private static class IndexEntry {
		String mail_id;
		long uid;
		List<String> flags = new ArrayList<String>();
	}

	private static class FolderIndex {
		long uid_validity = System.currentTimeMillis() / 1000;
		long next_uid = 1;
		final List<IndexEntry> entry_list = new ArrayList<IndexEntry>();

		IndexEntry find(String mail_id) {
			for (IndexEntry entry : entry_list) {
				if (entry.mail_id.equals(mail_id)) return entry;
			}
			return null;
		}

		void add(String mail_id, List<String> flags) {
			IndexEntry entry = find(mail_id);
			if (entry == null) {
				entry = new IndexEntry();
				entry.mail_id = mail_id;
				entry.uid = next_uid++;
				entry_list.add(entry);
			}
			if (flags != null) entry.flags = new ArrayList<String>(flags);
		}

		void remove(String mail_id) {
			entry_list.removeIf(entry -> entry.mail_id.equals(mail_id));
		}

		/**
		 * 索引に無い.emlへUIDを割り当て、消えたメールの索引を落とす
		 */
		boolean assign_missing(Path folder_dir) {
			boolean changed = false;
			Map<String, Long> file_time = new HashMap<String, Long>();
			try {
				DirectoryStream<Path> stream = Files.newDirectoryStream(folder_dir, "*.eml");
				try {
					for (Path path : stream) {
						String name = path.getFileName().toString();
						file_time.put(name.substring(0, name.length() - 4), Files.getLastModifiedTime(path).toMillis());
					}
				} finally {
					stream.close();
				}
			} catch (IOException ex) {
				return false;
			}

			List<String> missing_list = new ArrayList<String>();
			for (String mail_id : file_time.keySet()) {
				if (find(mail_id) == null) missing_list.add(mail_id);
			}
			missing_list.sort(new Comparator<String>() {
				@Override
				public int compare(String a, String b) {
					return Long.compare(file_time.get(a), file_time.get(b));
				}
			});
			for (String mail_id : missing_list) {
				add(mail_id, null);
				changed = true;
			}

			int before = entry_list.size();
			entry_list.removeIf(entry -> file_time.containsKey(entry.mail_id) == false);
			if (entry_list.size() != before) changed = true;
			return changed;
		}
	}
}
