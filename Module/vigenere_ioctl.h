/**************************************************************
* Class::  CSC-415-03 Spring 2026
* Name:: Rosa Melton
* Student ID:: 921337778
* GitHub-Name:: murlokian
* Project:: Assignment 6 - Device Drivers
*
* File:: vigenere_ioctl.h
*
* Description:: Defines the ioctl interface for the
*               Vigenere character driver
*
**************************************************************/

#ifndef VIGENERE_IOCTL_H
#define VIGENERE_IOCTL_H

#include <linux/ioctl.h>  //  to 'retool' io commands 

#define VIGENERE_MAGIC 'v'    // v as in viviparous  ....... 0x76
// nice convention for ioctl magic numbers (thank you linus and co)
// https://github.com/torvalds/linux/blob/master/Documentation/userspace-api/ioctl/ioctl-number.rst

#define VIGENERE_KEY_SIZE 64  // max size of key taken from user input 

// 2nd param in each define below reps unique number associated with ea. cmd for ioctl's use 
// no R/W for setting encryption, just 'flipping a switch'
#define VIGENERE_SET_ENCRYPT _IO(VIGENERE_MAGIC, 1)  
#define VIGENERE_SET_DECRYPT _IO(VIGENERE_MAGIC, 2)

// write to driver the key to use for string encryption/decryption
#define VIGENERE_SET_KEY     _IOW(VIGENERE_MAGIC, 3, char[VIGENERE_KEY_SIZE])

// to clear the driver's buffer 
#define VIGENERE_CLEAR       _IO(VIGENERE_MAGIC, 4)

#endif
