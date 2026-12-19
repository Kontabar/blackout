// PLANTILLA ANDROID — Blackout
// Tras ejecutar "npx cap add android", reemplaza el archivo generado:
//   android/app/src/main/java/com/blackout/app/MainActivity.java
// por este. Es lo que pone las capturas y la grabación de pantalla EN NEGRO.

package com.blackout.app;

import android.os.Bundle;
import android.view.WindowManager;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // FLAG_SECURE: el sistema operativo impide capturar o grabar esta pantalla.
        // La captura sale en negro y la grabación no registra nada.
        getWindow().setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        );
    }
}
