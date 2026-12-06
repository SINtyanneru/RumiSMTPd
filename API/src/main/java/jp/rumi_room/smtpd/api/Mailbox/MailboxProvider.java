package jp.rumi_room.smtpd.api.Mailbox;

/**
 * メールボックス提供プラグインが実装するインターフェース。
 * SMTPd.regist_mailbox_provider() で登録する（登録できるのは1つだけ）。
 */
public interface MailboxProvider {
	/**
	 * 認証する（パスワードは平文で渡される）
	 * @return 認証できたらtrue
	 */
	boolean authenticate(String username, String password);

	/**
	 * メール受信の準備（RCPT TOの時点で呼ばれる）。
	 * message_idはこのトランザクションのIDで、受信イベントでも同じIDが渡される。
	 * @return 受信してよければtrue、ユーザーが居なければfalse
	 */
	boolean prepare_receive(String recipient, String message_id);

	/**
	 * メールボックスを開く
	 * @return メールボックス。ユーザーが居なければnull
	 */
	Mailbox open_mailbox(String username);
}
