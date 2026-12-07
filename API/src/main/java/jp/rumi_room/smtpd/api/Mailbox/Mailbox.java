package jp.rumi_room.smtpd.api.Mailbox;

import java.io.InputStream;
import java.util.List;

/**
 * 開いたメールボックス1つ分。
 */
public interface Mailbox {
	/**
	 * フォルダ一覧
	 */
	List<String> folder_list();

	/**
	 * フォルダ内のメール一覧（古い順）
	 */
	List<MailSummary> mail_list(String folder);

	/**
	 * メール本文をストリームで開く
	 * @return 本文のストリーム。無ければnull
	 */
	InputStream open_mail(String folder, String mail_id);

	/**
	 * メールを削除する
	 */
	boolean delete_mail(String folder, String mail_id);

	/**
	 * メールを追加する
	 * @return 新しいメールID。失敗時はnull
	 */
	String append_mail(String folder, byte[] data, List<String> flags);

	/**
	 * メールのフラグを設定する（例: \Seen \Deleted）
	 */
	boolean set_flags(String folder, String mail_id, List<String> flags);

	/**
	 * フォルダを作る
	 */
	boolean create_folder(String folder);

	/**
	 * フォルダを削除する
	 */
	boolean delete_folder(String folder);

	/**
	 * フォルダ名を変更する
	 */
	boolean rename_folder(String old_name, String new_name);

	/**
	 * フォルダのUIDVALIDITY
	 */
	long uid_validity(String folder);

	/**
	 * フォルダの次に割り当てるUID
	 */
	long uid_next(String folder);
}
