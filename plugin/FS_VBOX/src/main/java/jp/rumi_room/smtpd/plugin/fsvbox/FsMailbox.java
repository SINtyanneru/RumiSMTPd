package jp.rumi_room.smtpd.plugin.fsvbox;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import jp.rumi_room.smtpd.api.Mailbox.MailSummary;
import jp.rumi_room.smtpd.api.Mailbox.Mailbox;

/**
 * ファイルシステム上のメールボックス1つ分。
 * 配置は <user_dir>/<folder>/<mail_id>.eml
 */
public class FsMailbox implements Mailbox {
	private final Path user_dir;

	public FsMailbox(Path user_dir) {
		this.user_dir = user_dir;
	}

	@Override
	public List<String> folder_list() {
		List<String> folder_list = new ArrayList<String>();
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
		folder_list.sort(null);
		return folder_list;
	}

	@Override
	public List<MailSummary> mail_list(String folder) {
		List<MailSummary> mail_list = new ArrayList<MailSummary>();
		Path folder_dir = resolve_folder(folder);
		if (folder_dir == null || Files.isDirectory(folder_dir) == false) return mail_list;
		try {
			DirectoryStream<Path> stream = Files.newDirectoryStream(folder_dir, "*.eml");
			try {
				for (Path path : stream) {
					String name = path.getFileName().toString();
					String id = name.substring(0, name.length() - 4);
					mail_list.add(new MailSummary(
						id,
						Files.size(path),
						Files.getLastModifiedTime(path).toMillis()
					));
				}
			} finally {
				stream.close();
			}
		} catch (IOException ex) {
			//一覧が取れなければ空で返す
		}
		mail_list.sort(new Comparator<MailSummary>() {
			@Override
			public int compare(MailSummary a, MailSummary b) {
				return Long.compare(a.date(), b.date());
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
		return true;
	}
}
