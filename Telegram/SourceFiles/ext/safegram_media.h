/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include <QtCore/QString>

class QWidget;
class HistoryItem;

namespace Window {
class SessionController;
} // namespace Window

namespace SafeGram {

void ApplyWindowsBackdrop(QWidget *window, int mode);
void RefreshAllWindowBackdrops();
[[nodiscard]] bool LaunchExternalVideoPlayer(const QString &filePath);

void ShowMessageShotBox(
	not_null<Window::SessionController*> controller,
	not_null<HistoryItem*> item);
void ShowDcDiagnosticsBox(not_null<Window::SessionController*> controller);

} // namespace SafeGram
