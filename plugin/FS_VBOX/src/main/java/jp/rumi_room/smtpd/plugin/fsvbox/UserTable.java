package jp.rumi_room.smtpd.plugin.fsvbox;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * user.csvによるユーザー管理。
 * 形式は「メールアドレス,SHA-256ハッシュ(16進)」で、#始まりはコメント。
 * ファイルが更新されたら自動で読み直す。
 */
public class UserTable {
	private final Path csv_path;
	private Map<String, String> table;
	private FileTime loaded_time;

	public UserTable(Path csv_path) {
		this.csv_path = csv_path;
		this.table = new HashMap<String, String>();
		reload();
	}

	/**
	 * ユーザーが居るか（メールアドレスは大小文字を区別しない）
	 */
	public synchronized boolean exists(String email) {
		reload_if_changed();
		return table.containsKey(email.toLowerCase());
	}

	/**
	 * 認証する（パスワードは平文で受け取り、SHA-256で照合する）
	 */
	public synchronized boolean authenticate(String email, String password) {
		reload_if_changed();
		String stored = table.get(email.toLowerCase());
		if (stored == null) return false;
		String hash = sha256_hex(password);
		return MessageDigest.isEqual(
			stored.getBytes(StandardCharsets.UTF_8),
			hash.getBytes(StandardCharsets.UTF_8)
		);
	}

	private void reload_if_changed() {
		try {
			if (Files.exists(csv_path) == false) return;
			FileTime time = Files.getLastModifiedTime(csv_path);
			if (loaded_time == null || time.equals(loaded_time) == false) {
				reload();
			}
		} catch (IOException ex) {
			//読めない間は前の表のまま
		}
	}

	private void reload() {
		Map<String, String> new_table = new HashMap<String, String>();
		try {
			if (Files.exists(csv_path)) {
				List<String> line_list = Files.readAllLines(csv_path, StandardCharsets.UTF_8);
				for (String line : line_list) {
					line = line.trim();
					if (line.isEmpty() || line.startsWith("#")) continue;
					String[] field_list = line.split(",", 2);
					if (field_list.length != 2) continue;
					new_table.put(field_list[0].trim().toLowerCase(), field_list[1].trim().toLowerCase());
				}
				loaded_time = Files.getLastModifiedTime(csv_path);
			}
		} catch (IOException ex) {
			//読めない間は前の表のまま
			return;
		}
		table = new_table;
	}

	private static String sha256_hex(String text) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(text.getBytes(StandardCharsets.UTF_8));
			StringBuilder sb = new StringBuilder();
			for (byte b : hash) {
				sb.append(String.format("%02x", b));
			}
			return sb.toString();
		} catch (NoSuchAlgorithmException ex) {
			//SHA-256が無い環境はあり得ない
			throw new RuntimeException(ex);
		}
	}
}
