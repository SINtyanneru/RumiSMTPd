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
}
