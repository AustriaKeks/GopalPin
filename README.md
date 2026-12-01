# GopalPin
Documenting my finds about the Medion GoPal anti-theft system(with next to no experience regarding the languages). My Device is a medion P4440


## important discoveries:
ST.exe is responsible for triggering the pinlock window
IOCTL_HAL_READ_SECRET/IOCTL_HAL_WRITE_SECRET seem to write/read to a hidden system partition, could store either the pin or registry ect.
Editing the value of HKLM/Drivers/Builtin/BusIoctl triggers the pinlock window, along with it´s side effects to open. 
The PinLock executable is called PL.exe, should be in the fs folder in this repo


20/11/26:
When looking at ST.exe(smartouch?) in Binary Ninja, the Strings `STMgr::SmartTouch::Call( IOCTL_HAL_READ_SECRET (%d)` and `STMgr::SmartTouch::Call( IOCTL_HAL_WRITE_SECRET (%d)` can be found. This command reads/writes normally hidden data. In this case it´s a section called "secret". This isn´t in Windows CE by default and was instead added by the people behind this PNA, which leads me to belive that this is where either the regular Passcode, the Superpin, or even BOTH are stored. They´re very likely to be encrypted, but still a major find. The mentioned ST.exe will be provided above, hopefully somebody can find out more about what it does and wether it can be used for reading the passcode.

21/11/26:
Just dumped as much of the windows CE image as possible, unfortunately the dlls didn´t want to export. The oem.res file has some more strings related to IOCTL and such. Another big discovery, changing HKLM/Drivers/Builtin/BusIoctl to another value seems to change the devices behavior. Changing it to 0 shows the password screen, albeit not working whatsoever. When the device is booted into the Pin mode, no other drives mount except the ROM. However, you can still add executables to the desktop and startup directories in the windows directory before rebooting into this state. The program which shows the pin windows is called "PinLock" (PL.exe)

1/12/26
I DID IT!!! Ok well, a bit of Cuckcoding was involved as this whole thing simply is too difficult for my knowledge of C++, windows CE ect. This program was made for the P4440, if you´re extremely lucky then your PNA might just have the same offsets. Funny enough the Superpin is not calculated from hardware IDs. Ok, it might be, but it´s stored with a very simple encryption algorithm after that. Usage for the provided program:
-Drag secretdump.exe into any folder on the PNA.
-insert a SD-Card and execute the program
-drag the new files "deviceid.bin" and "secret.bin" into the folder containing the python script.
-execute the script (python superpin.py --secret secret.bin --deviceid deviceid.bin)
-profit

again, I really do dislike that I had to resort to cuckcoding, but man, it really is mindboggling just how much better it is at this stuff than me. 
