# JNA binds UniFFI's native methods and structures by reflection.
-dontwarn java.awt.**
-keep class com.sun.jna.** { *; }
-keep class * extends com.sun.jna.** { *; }
-keep class dev.rs_pass.ffi.** { *; }
