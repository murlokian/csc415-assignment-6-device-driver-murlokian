/**************************************************************
* Class::  CSC-415-03 Spring 2026
* Name:: Rosa Melton
* Student ID:: 921337778
* GitHub-Name:: murlokian
* Project:: Assignment 6 - Device Drivers
*
* File:: vigenere_char_driver.c
*
* Description:: Character device driver implementation for a
*               Vigenere cipher encryption/decryption service.
*
* Creates /dev/vigenere and allows user-space programs to
*       > send strings to encrypt/decrypt
*       > configure cipher key
*       > toggle encrypt/decrypt mode
*       > clear driver buffers
*
*  Stores driver state per open file instance using file->private_data
*  (like the approach shown in class/vids)
*  A mutex protects each open session's buffers, key, and mode 
*
**************************************************************/

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/device.h>
#include <linux/cdev.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/mutex.h>

#include "vigenere_ioctl.h"

#define DEVICE_NAME "vigenere"
#define CLASS_NAME  "vigenere_class"
#define BUF_SIZE 1024

#define MODE_ENCRYPT 1
#define MODE_DECRYPT 2

static dev_t dev_num;
static struct class *vig_class;
static struct cdev vig_cdev;

// per-open driver state
// each open("/dev/vigenere") gets its own copy of this struct
// avoids shared global input/key/output buffers between user programs
struct vig_state {
    char input_buf[BUF_SIZE];
    char output_buf[BUF_SIZE];
    char key_buf[VIGENERE_KEY_SIZE];

    size_t data_len;
    size_t key_len;
    int mode;

    struct mutex lock;
};

// helper for encryption/decryption
static int shift_amt(char k) 
{
    if (k >= 'a' && k <= 'z') {
        return (k - 'a');
    }
    else if (k >= 'A' && k <= 'Z'){
        return (k - 'A');
    }
    else {
        return 0;
    }
}

// encrypts a SINGLE character using a SINGLE key character
// only alphabetic chars transformed, punctuation/spaces preserved
static char encrypt_char(char c, char k)
{
    int shift = shift_amt(k);

    if (c >= 'a' && c <= 'z')
        return 'a' + ((c - 'a' + shift) % 26);

    if (c >= 'A' && c <= 'Z')
        return 'A' + ((c - 'A' + shift) % 26);

    return c;
}

/*
* reverse operation of encrypt_char()
*
* +26 prevents negative modulo behavior
*/
static char decrypt_char(char c, char k)
{
    int shift = shift_amt(k);

    if (c >= 'a' && c <= 'z')
        return 'a' + ((c - 'a' - shift + 26) % 26);

    if (c >= 'A' && c <= 'Z')
        return 'A' + ((c - 'A' - shift + 26) % 26);

    return c;
}

// MEAT AND POTATOES;
//      performs full buffer encryption/decryption for ONE open session
static void transform_buffer(struct vig_state *state)
{
    size_t i;
    size_t key_index = 0;

    memset(state->output_buf, 0, BUF_SIZE);

    if (state->key_len == 0)
        return;

    for (i = 0; i < state->data_len; i++) {
        char c = state->input_buf[i];

        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
            char k = state->key_buf[key_index % state->key_len];

            if (state->mode == MODE_ENCRYPT)
                state->output_buf[i] = encrypt_char(c, k);
            else
                state->output_buf[i] = decrypt_char(c, k);

            key_index++;
        } else {
            state->output_buf[i] = c;
        }
    }
}

// called when user-space opens /dev/vigenere
// allocates a fresh state struct and stores it in file->private_data
// this is how this driver keeps different opens independent

static int vig_open(struct inode *inode, struct file *file)
{
    struct vig_state *state;

    state = kmalloc(sizeof(*state), GFP_KERNEL);
    if (state == NULL)
        return -ENOMEM;

    memset(state, 0, sizeof(*state));

    strncpy(state->key_buf, "KEY", VIGENERE_KEY_SIZE);
    state->key_buf[VIGENERE_KEY_SIZE - 1] = '\0';
    state->key_len = 3;
    state->mode = MODE_ENCRYPT;

    mutex_init(&state->lock);

    file->private_data = state;

    printk(KERN_INFO "vigenere: device opened, per-open state allocated\n");
    return 0;
}

// called when user-space closes /dev/vigenere
// frees the per-open state allocated in vig_open()
static int vig_release(struct inode *inode, struct file *file)
{
    struct vig_state *state = file->private_data;

    kfree(state);
    file->private_data = NULL;

    printk(KERN_INFO "vigenere: device closed, per-open state freed\n");
    return 0;
}


// receives user-space input via write()
// copies plaintext/ciphertext from user-space into this open session's
// kernel buffer, then transforms it into this session's output buffer
static ssize_t vig_write(struct file *file, const char __user *buf,
                         size_t len, loff_t *offset)
{
    struct vig_state *state = file->private_data;

    if (state == NULL)
        return -ENODEV;

    if (len >= BUF_SIZE)
        len = BUF_SIZE - 1;

    mutex_lock(&state->lock);

    memset(state->input_buf, 0, BUF_SIZE);

    if (copy_from_user(state->input_buf, buf, len)) {
        mutex_unlock(&state->lock);
        return -EFAULT;
    }

    state->data_len = len;

    // reset offset so next read begins at start of new output
    *offset = 0;

    transform_buffer(state);

    mutex_unlock(&state->lock);

    printk(KERN_INFO "vigenere: wrote and transformed %zu bytes\n", len);
    return len;
}


// returns encrypted/decrypted result back to user-space
static ssize_t vig_read(struct file *file, char __user *buf,
                        size_t len, loff_t *offset)
{
    struct vig_state *state = file->private_data;
    size_t bytes_left;

    if (state == NULL)
        return -ENODEV;

    mutex_lock(&state->lock);

    if (*offset >= state->data_len) {
        mutex_unlock(&state->lock);
        return 0;
    }

    bytes_left = state->data_len - *offset;

    if (len > bytes_left)
        len = bytes_left;

    if (copy_to_user(buf, state->output_buf + *offset, len)) {
        mutex_unlock(&state->lock);
        return -EFAULT;
    }

    *offset += len;

    mutex_unlock(&state->lock);

    printk(KERN_INFO "vigenere: read %zu bytes\n", len);
    return len;
}

/*
* ioctl command handler
*
* used for:
*   - changing mode (encrypy decrypt)
*   - setting key
*   - clearing buffers
* 
* file: open fd; `private_data` holds internal buffers and state
*
* cmd:  the ioctl command code sent by the user application
*        (ie VIGENERE_SET_ENCRYPT, VIGENERE_SET_KEY, ...)
* arg:  optional argument passed by the user application;
*        handled differently based on cmd
*
* returns 0 on success, or a negative error code on failure
*/
static long vig_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    // retrieve the per-open state struct stored during open()
    // all buffers, keys, and mode settings are scoped to this instance,
    // so every operation in this function works through this pointer
    struct vig_state *state = file->private_data;

    // temporary kernel-space buffer used to safely receive the key
    // from user space before copying it into the state struct 
    //staging the copy here lets us validate the data before
    // acquiring the mutex, keeping the critical section short
    char temp_key[VIGENERE_KEY_SIZE];

    // if private_data was never set, there is nothing to operate on.
    // return ENODEV to signal that the device is not usable
    if (state == NULL)
        return -ENODEV;

    switch (cmd) {

    /* VIGENERE_SET_ENCRYPT: switch the driver into encryption mode.
    * after updating the mode, transform_buffer() is called immediately
    * so the output buffer reflects the new mode right away. any
    * subsequent read() will return the encrypted version of the
    * current input buffer without requiring a new write() */
    case VIGENERE_SET_ENCRYPT:
        mutex_lock(&state->lock);
        state->mode = MODE_ENCRYPT;
        transform_buffer(state);      // re-encrypt current input buffer 
        mutex_unlock(&state->lock);
        printk(KERN_INFO "vigenere: mode set to encrypt\n");
        break;

    // VIGENERE_SET_DECRYPT: mirror of SET_ENCRYPT for decryption mode.
    //  the same pipeline is reused; only the mode variable changes,
    // which causes transform_buffer() to apply the inverse operation
    case VIGENERE_SET_DECRYPT:
        mutex_lock(&state->lock);
        state->mode = MODE_DECRYPT;
        transform_buffer(state);      // re-decrypt current input buffer 
        mutex_unlock(&state->lock);
        printk(KERN_INFO "vigenere: mode set to decrypt\n");
        break;

    /* VIGENERE_SET_KEY: update the cipher key used for transformation.
    *
    * the copy from user space is done before acquiring the mutex to
    * avoid holding the lock during a potentially faulting memory
    * operation. if the copy fails, we return early without ever
    * touching shared state.
    *
    * after a successful copy, we re-run transform_buffer() so the
    * output immediately reflects the new key, consistent with the
    * behavior of the mode-change cases above. */
    case VIGENERE_SET_KEY:
        /* zero out the temp buffer first to ensure no leftover data
        * remains if the user-provided string is shorter than the
        * maximum key size; prevents garbage from leaking into
        * the key buffer via strncpy below. */
        memset(temp_key, 0, VIGENERE_KEY_SIZE);

        // copy at most VIGENERE_KEY_SIZE - 1 bytes from user space,
        // leaving room for a null terminator
        // returns non-zero if any bytes could not be read from the user address 
        if (copy_from_user(temp_key,
                           (char __user *)arg,
                           VIGENERE_KEY_SIZE - 1))
            return -EFAULT;

        mutex_lock(&state->lock);

        // copy the validated key into the state struct and force-terminate it 
        // to guarantee it is a valid C string regardless of what the user application sent
        strncpy(state->key_buf, temp_key, VIGENERE_KEY_SIZE);
        state->key_buf[VIGENERE_KEY_SIZE - 1] = '\0';

        // calculate and cache the key length so transform_buffer()
        // does not need to recompute it on every read/write 
        state->key_len = strnlen(state->key_buf, VIGENERE_KEY_SIZE);

        // an empty key is not valid for the Vigenere cipher since the algo requires
        // at least one key character for the modulo cycling logic to work correctly
        if (state->key_len == 0) {
            mutex_unlock(&state->lock);
            return -EINVAL;
        }

        transform_buffer(state);      // apply new key to current buffer
        mutex_unlock(&state->lock);
        printk(KERN_INFO "vigenere: key updated\n");
        break;

    /* VIGENERE_CLEAR: wipe both the input and output buffers and reset
    * the stored data length to zero. 
    * after this command, read() will return nothing until the user application writes new input
    * this also discards any previously transformed output, ensuring
    * stale ciphertext or plaintext cannot be read back unintentionally. */
    case VIGENERE_CLEAR:
        mutex_lock(&state->lock);
        memset(state->input_buf,  0, BUF_SIZE);   // clear raw input 
        memset(state->output_buf, 0, BUF_SIZE);   // clear transformed output 
        state->data_len = 0;                      // mark buffers as empty
        mutex_unlock(&state->lock);
        printk(KERN_INFO "vigenere: buffers cleared\n");
        break;

    // any unrecognized command code is rejected with EINVAL
    //      (std convention for ioctl handlers in Linux)
    default:
        return -EINVAL;
    }

    // all recognized commands completed successfully
    return 0;
}

// maps Linux file ops to  driver's functions
static struct file_operations fops = {
    .owner = THIS_MODULE,
    .open = vig_open,
    .release = vig_release,
    .read = vig_read,
    .write = vig_write,
    .unlocked_ioctl = vig_ioctl,
};

// module initialization 
// runs during insmod
static int __init vigenere_init(void)
{
    int ret;

    ret = alloc_chrdev_region(&dev_num, 0, 1, DEVICE_NAME);
    if (ret < 0)
        return ret;

    cdev_init(&vig_cdev, &fops);
    vig_cdev.owner = THIS_MODULE;

    ret = cdev_add(&vig_cdev, dev_num, 1);
    if (ret < 0) {
        unregister_chrdev_region(dev_num, 1);
        return ret;
    }

    vig_class = class_create(CLASS_NAME);
    if (IS_ERR(vig_class)) {
        cdev_del(&vig_cdev);
        unregister_chrdev_region(dev_num, 1);
        return PTR_ERR(vig_class);
    }

    device_create(vig_class, NULL, dev_num, NULL, DEVICE_NAME);

    printk(KERN_INFO "vigenere: loaded major=%d minor=%d\n",
           MAJOR(dev_num), MINOR(dev_num));

    return 0;
}


// cleanup function called during rmmod
static void __exit vigenere_exit(void)
{
    device_destroy(vig_class, dev_num);
    class_destroy(vig_class);
    cdev_del(&vig_cdev);
    unregister_chrdev_region(dev_num, 1);

    printk(KERN_INFO "vigenere: unloaded\n");
}

module_init(vigenere_init);
module_exit(vigenere_exit);

// don't mark me as tainted
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Rosa Melton");
MODULE_DESCRIPTION("CSC415 Vigenere Cipher Character Device Driver");