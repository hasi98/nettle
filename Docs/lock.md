# Lock Nettle on a Windows PC

With the lock on, everyone who uses the PC can still look at everything in Nettle. Blocks, speed limits and settings of the monitoring service can only be changed with permission. This is useful for a child's PC, or a PC that several people share.

## Before you start

- Install Nettle 1.2 or newer with the installer. The portable version and Nettle for Linux cannot be locked.
- Give the person a **standard Windows account**. An administrator can always remove the lock, and Nettle warns you if the account in use is one. In Windows: **Settings > Accounts > Family & other users**.
- You need the password of a Windows administrator on that PC, once.

## Lock another PC from your own

1. [Pair the two PCs](remote.md#desktop-pc-on-the-same-network). On the PC you want to lock, choose **Allow changes**.
2. On your own PC, open **Remote**, select the other PC and choose **Lock changes…**.
3. Choose how the lock opens on the other PC itself:
   - **Windows administrator:** someone enters the password of an administrator account.
   - **Custom passcode:** you choose one with at least 6 characters. An administrator still works too.
4. Choose **Ask on that PC**. On the other PC, choose **Allow**, and let a Windows administrator agree.

The other PC now shows "Managed by" and the name of your PC. Your changes from the **Remote** tab always work. Other paired PCs can only look.

To change the passcode or remove the lock later, choose **Lock is on…** in the same place.

## Lock only this PC

Open **Settings > Lock**, choose how it opens, and choose **Turn on the lock**. Windows asks for an administrator.

## Open the lock

Choose **Unlock** above the Firewall page, or just make a change: Nettle then asks for permission. The lock stays open for 10 minutes and closes by itself. **Lock now** closes it sooner.

After 5 wrong passcodes you have to wait, and longer after each further wrong one. An administrator can open the lock at any time.

## If you forgot the passcode

- From the PC that manages the lock, set a new one.
- On the locked PC, choose **Use an administrator**.
- Or run this in PowerShell as administrator on the locked PC:

  ```powershell
  & "C:\Program Files\Nettle\nettle-service.exe" lock off
  ```

## What the lock does not do

- A block applies to one program file. Another program, or a copy of the same program in another folder, is not blocked.
- Blocks and limits stay in place when someone closes Nettle on the locked PC, but you cannot change them from your own PC until Nettle runs there again.
- Remote control belongs to a Windows account. If someone else signs in on the locked PC, blocks still apply, but you cannot reach that PC from the **Remote** tab.
- The look of the window, such as its colors, is not locked. Neither is starting Nettle with Windows.
- It does not stop someone who can start the PC from a USB stick or has an administrator password.

## Technical details

- **Where it is checked:** in the Nettle service, which runs as part of Windows. Changing or replacing the window of Nettle does not get around it.
- **Your PC's changes:** the service on the locked PC gives a random number for each change, and your PC signs it together with the change. Each number works once, for a short time.
- **The passcode:** your PC encrypts it for the service on the locked PC, so the Nettle window there cannot read it. The service keeps only a salted hash (PBKDF2, 600,000 rounds).
- **Storage:** `HKLM\SOFTWARE\Nettle\Lock` in the registry, which only administrators and Windows itself can read. When the lock is turned on, Nettle also stops other users from changing files in `%ProgramData%\Nettle`.
