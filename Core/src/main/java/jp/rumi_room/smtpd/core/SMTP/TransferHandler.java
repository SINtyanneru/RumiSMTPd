package jp.rumi_room.smtpd.core.SMTP;

import java.io.*;
import java.net.Socket;

public class TransferHandler {
	private final long MAX_SIZE = 524288000;

	private final Socket socket;
	private final BufferedReader in;
	private final BufferedWriter out;

	public TransferHandler(Socket socket) throws IOException {
		this.socket = socket;
		this.in = new BufferedReader(new InputStreamReader(socket.getInputStream(), "ISO-8859-1"));
		this.out = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), "ISO-8859-1"));
	}

	public void start() throws IOException{
		socket.setSoTimeout(5 * 60 * 1000);

		send("220 ESMTP RumiSMTPd zhunbi okke-");

		String line;
		while ((line = in.readLine()) != null) {
			String[] parts = line.split(" ");
			String command = parts[0].toUpperCase();

			switch (command) {
				case "HELO": {
					send("250 joukoso");
					break;
				}

				case "EHLO": {
					send("250-SIZE " + MAX_SIZE);
					send("250 RumiSMTPd");
					break;
				}

				case "QUIT": {
					send("221 sainala");
					break;
				}

				case "MAIL": {
					break;
				}

				case "RCPT": {
					break;
				}

				case "DATA": {
					break;
				}

				default: {
					send("502 nani ittenda omae, korosuzo.");
					break;
				}
			}
		}
	}

	/**
	 * textに\r\nをつけて送りつける
	 */
	private void send(String text) throws IOException {
		out.write(text + "\r\n");
		out.flush();
	}
}
