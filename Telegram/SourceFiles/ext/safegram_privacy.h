/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include <QtCore/QByteArray>
#include <QtCore/QString>

namespace Window {
class SessionController;
} // namespace Window

namespace SafeGram {

[[nodiscard]] QString StripTrackingParams(const QString &url);
[[nodiscard]] QString DetectPhishingRisk(const QString &url);
[[nodiscard]] QString DetectLeakedSecret(const QString &text);
[[nodiscard]] QByteArray StripJpegMetadata(const QByteArray &jpegBytes);
[[nodiscard]] QString AnonymizeFilename(
	const QString &originalName,
	const QString &mime);

void RefreshVaultDialogVisibility();
void TriggerKaboomWipe(Window::SessionController *controller);

void ShowPrivacyCheckupBox(not_null<Window::SessionController*> controller);
void ShowVaultManagerBox(not_null<Window::SessionController*> controller);

} // namespace SafeGram
