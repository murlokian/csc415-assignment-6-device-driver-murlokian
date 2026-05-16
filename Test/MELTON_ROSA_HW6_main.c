/**************************************************************
* Class::  CSC-415-03 Spring 2026
* Name:: Rosa Melton
* Student ID:: 921337778
* GitHub-Name:: murlokian
* Project:: Assignment 6 - Device Drivers
*
* File:: MELTON_ROSA_HW6_main.c
*
* Description:: Test program for cipher character driver to provide
*               a user-interactable interface by taking in a KEY and
*               a string to encrypt or decrypt.
*               For demo purposes, the user has the option of decrypting
*               the last encrypted string with previously stored key and string 
*
**************************************************************/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>

#include "../Module/vigenere_ioctl.h"

#define DEVICE_PATH "/dev/vigenere"
#define BUF_SIZE 1024

static void print_options();

static void drop_newline(char *s);
static void read_result(int fd, char *buf);

static void do_transform(int fd, int mode, char *last_key, char *last_encrypted,
                         const char *forced_input);

int main(void)
{
    int fd;
    char choice[16];
    char last_key[VIGENERE_KEY_SIZE] = "";
    char last_encrypted[BUF_SIZE] = "";

    fd = open(DEVICE_PATH, O_RDWR);
    if (fd < 0) {
        perror("open");
        return EXIT_FAILURE;
    }

    printf("Opened %s\n", DEVICE_PATH);

    while (1) {
        print_options();

        if (fgets(choice, sizeof(choice), stdin) == NULL)
            break;

        switch (choice[0]) {
            case '1':
                 do_transform(fd, VIGENERE_SET_ENCRYPT, last_key, last_encrypted, NULL);
                break;

            case '2':
                do_transform(fd, VIGENERE_SET_DECRYPT, last_key, last_encrypted, NULL);
                break;

            case '3':
                if (strlen(last_encrypted) == 0) {
                    printf("No encrypted string has been saved yet.\n");
                } else {
                    printf("Using saved key: %s\n", last_key);
                    printf("Saved encrypted string: %s\n", last_encrypted);
                    do_transform(fd, VIGENERE_SET_DECRYPT, last_key,
                                 last_encrypted, last_encrypted);
                }
                break;

            case '4':
                if (ioctl(fd, VIGENERE_CLEAR) < 0) {
                    perror("ioctl clear");
                } else {
                    // clear last saved encrypted string as well 
                    memset(last_key, 0, VIGENERE_KEY_SIZE);
                    memset(last_encrypted, 0, BUF_SIZE);
                    printf("Driver buffer and saved test data cleared.\n");
                }
                break;

            case '5':
                close(fd);
                printf("Closed device.\n");

                return EXIT_SUCCESS;
        }
    }

     close(fd);
    return EXIT_SUCCESS;
}

static void print_options() {
    printf("\n---- VIGENERE CIPHER ----\n");
    printf("1. Encrypt a string\n");
    printf("2. Decrypt a string\n");
    printf("3. [DEMO] Decrypt last encrypted string\n");
    printf("4. Clear driver buffer\n");
    printf("5. Quit\n");

    printf("\n> ");
}

// helper function for fgets() calls as fgets maintains '\n' if space in buffer
// used for cleaner and consistent terminal output only 
static void drop_newline(char *s) {
    s[strcspn(s, "\n")] = '\0';
}

// reads [en/de]crypted result from driver
// driver initially stores output internally after calling write(),
// read_result required to read this result into user-end buffer for terminal to print 
static void read_result(int fd, char *buf) {
    int n; // holds the size of driver's result 

    // read up to (max buffer size - 1) bytes,
    // ensure room for null terminator 
    n = read(fd, buf, BUF_SIZE - 1);
    if (n < 0) {
        perror("read");
        exit(EXIT_FAILURE);
    }

    // %s print insurance :-)
    buf[n] = '\0';
}

/* MEAT AND POTATOES -
*   performs encryption or decryption via the vigenere driver   
*
*   mode set to ENCRYPT or DECRYPT (see vigenere_ioctl.h) 
*   This flip switch determines which ioctl cmd to send before writing input
*
*   [FOR CASE 3] 
*       also stores last key used and last string encrypted for demo purposes
*       (no interaction with driver here)
*/
static void do_transform(int fd, int mode, char *last_key, char *last_encrypted,
                         const char *forced_input) 
{
    char key[VIGENERE_KEY_SIZE];
    char input[BUF_SIZE];
    char output[BUF_SIZE];

    // forced_input is used for case 3 DEMO
    // if NOT NULL, last key and last encrypted will be used immediately to decrypt 
    // else, await user input for string transformation
    if (forced_input == NULL) {
        printf("Enter key: ");
        if (fgets(key, sizeof(key), stdin) == NULL)
            return;
        drop_newline(key);
    } else {
        // reuse key from last encryption call
        strncpy(key, last_key, sizeof(key));
        key[sizeof(key) - 1] = '\0';
    }

    if (strlen(key) == 0) {
        printf("**Key cannot be empty**\n");
        return;
    }

    // sending key to char driver...
    if (ioctl(fd, VIGENERE_SET_KEY, key) < 0) {
        perror("ioctl set key");
        return;
    }

    // telling ioctl to set encrypt or decrypt cmd based on user-set mode 
    if (mode == VIGENERE_SET_ENCRYPT) {
        if (ioctl(fd, VIGENERE_SET_ENCRYPT) < 0) {
            perror("ioctl encrypt");
            return;
        }
        printf("Enter plaintext: ");
    } else {
        if (ioctl(fd, VIGENERE_SET_DECRYPT) < 0) {
            perror("ioctl decrypt");
            return;
        }

        if (forced_input == NULL)
            printf("Enter ciphertext: ");
    }

    // read from user input to send to driver via write()
    if (forced_input == NULL) {
        if (fgets(input, sizeof(input), stdin) == NULL)
            return;
        drop_newline(input);
    } else {
        // reuse last encrypted string to send to driver
        strncpy(input, forced_input, sizeof(input));
        input[sizeof(input) - 1] = '\0';
    }

    if (write(fd, input, strlen(input)) < 0) {
        perror("write");
        return;
    }

    read_result(fd, output);

    if (mode == VIGENERE_SET_ENCRYPT) {
        printf("\n\tEncrypted --> %s\n", output);

        strncpy(last_key, key, VIGENERE_KEY_SIZE);
        last_key[VIGENERE_KEY_SIZE - 1] = '\0';

        strncpy(last_encrypted, output, BUF_SIZE);
        last_encrypted[BUF_SIZE - 1] = '\0';
    } else {
        printf("\n\tDecrypted --> %s\n", output);
    }
}
