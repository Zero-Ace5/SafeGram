/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include <QtCore/QString>

class History;

namespace Window {
class SessionController;
} // namespace Window

namespace SafeGram {

void ShowTranslateMessageBox(
	not_null<Window::SessionController*> controller,
	const QString &sourceText);
void ShowByokTranscribeBox(
	not_null<Window::SessionController*> controller,
	const QString &localAudioPath);
void ShowByokSummarizeChatBox(
	not_null<Window::SessionController*> controller,
	not_null<History*> history);
void ShowByokConfigBox(not_null<Window::SessionController*> controller);

} // namespace SafeGram
