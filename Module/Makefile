KERNELDIR=/lib/modules/`uname -r`/build

# This the the Makefile for the device driver (not your demonstration program)

#Change the base name here to your module file name - no extension
BASENAME=vigenere_char_driver


MODULES = $(BASENAME).ko 
obj-m += $(BASENAME).o 

all:
	make -C $(KERNELDIR) M=$(PWD) modules

clean:
	make -C $(KERNELDIR) M=$(PWD) clean

# REQUIRED BEFORE RUNNING main.c IN /Test
# (from lecture slides)
# sudo rmmod vigenere_char_driver
# sudo insmod vigenere_char_driver.ko