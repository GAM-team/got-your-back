import os
import tempfile
import unittest

from fmbox import fmbox


class MboxTest(unittest.TestCase):

  def test_non_utf8_separator_does_not_interrupt_restore(self):
    first = b'file123@example.org Sat Jan  1 00:00:00 2000 \xa3'
    second = 'Ren\u00e9@example.org Sun Jan  2 00:00:00 2000'
    with tempfile.TemporaryDirectory() as directory:
      path = os.path.join(directory, 'mail.mbox')
      with open(path, 'wb') as stream:
        stream.write(os.linesep.encode().join([
            b'From ' + first, b'Subject: first', b'', b'body \xff',
            b'From ' + second.encode(), b'Subject: second', b'', b'next', b'']))
      mailbox = fmbox(path)
      with mailbox._file:
        message = mailbox.next()
        self.assertEqual(message.get_from().encode(errors='surrogateescape'), first)
        self.assertEqual(message.get_from().split('@')[0], 'file123')
        self.assertEqual(message.as_bytes(), b'Subject: first\n\nbody \xff\n')
        message = mailbox.next()
        self.assertEqual(message.get_from(), second)
        self.assertEqual(message.as_bytes(), b'Subject: second\n\nnext\n')
        self.assertRaises(StopIteration, mailbox.next)

  def test_foreign_line_endings_in_separators(self):
    newline = b'\n' if os.linesep == '\r\n' else b'\r\n'
    with tempfile.TemporaryDirectory() as directory:
      path = os.path.join(directory, 'mail.mbox')
      with open(path, 'wb') as stream:
        for sender in (b'first', b'second', b'third\xa3'):
          stream.write(b'From ' + sender + newline + b'Subject: test' + newline * 2)
      mailbox = fmbox(path)
      with mailbox._file:
        self.assertEqual(mailbox.next().get_from(), 'first')
        self.assertEqual(mailbox.next().get_from(), 'second')
        self.assertEqual(mailbox.next().get_from().encode(errors='surrogateescape'), b'third\xa3')
      mailbox = fmbox(path)
      with mailbox._file:
        mailbox.skip()
        self.assertEqual(mailbox.next().get_from(), 'second')
