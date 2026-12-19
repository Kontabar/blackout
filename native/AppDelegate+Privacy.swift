// PLANTILLA iOS — Blackout
// iOS NO permite poner las capturas en negro (es una limitación de Apple).
// Lo que sí se puede, y esto lo hace:
//   1) Tapar la pantalla con una capa opaca cuando la app pasa a segundo plano
//      (así no se ve nada en el selector de apps ni en una grabación de fondo).
//   2) Detectar que el usuario hizo una captura y avisar (p. ej. notificar al otro).
//
// Tras "npx cap add ios", abre ios/App/App/AppDelegate.swift y añade estas
// llamadas: invoca setupPrivacy() al final de didFinishLaunchingWithOptions.

import UIKit

extension AppDelegate {

    func setupPrivacy() {
        let nc = NotificationCenter.default

        // 1) Capa opaca al salir a segundo plano
        nc.addObserver(forName: UIApplication.willResignActiveNotification,
                       object: nil, queue: .main) { [weak self] _ in
            self?.showPrivacyCover()
        }
        nc.addObserver(forName: UIApplication.didBecomeActiveNotification,
                       object: nil, queue: .main) { [weak self] _ in
            self?.hidePrivacyCover()
        }

        // 2) Detección de captura de pantalla
        nc.addObserver(forName: UIApplication.userDidTakeScreenshotNotification,
                       object: nil, queue: .main) { _ in
            // Avisar a la capa web para que notifique al contacto.
            // (puentear a JS vía el WebView / un plugin de Capacitor)
            NotificationCenter.default.post(name: Notification.Name("blackout.screenshot"),
                                            object: nil)
        }
    }

    private static var coverTag = 99999

    private func showPrivacyCover() {
        guard let w = window, w.viewWithTag(AppDelegate.coverTag) == nil else { return }
        let cover = UIView(frame: w.bounds)
        cover.backgroundColor = .black
        cover.tag = AppDelegate.coverTag
        cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        w.addSubview(cover)
    }

    private func hidePrivacyCover() {
        window?.viewWithTag(AppDelegate.coverTag)?.removeFromSuperview()
    }
}
